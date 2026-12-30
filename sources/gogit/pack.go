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
	idx   int
	index *gitobj.Index
	file  interface {
		io.ReaderAt
		io.Closer
	}
	data     []byte // Full mapped pack for small packs (<=24 MiB).
	end      int64
	hashSize int
}

const (
	directPackLimit       = 32
	smallPackMmapMaxBytes = 24 << 20
	smallPackMmapTotalMax = 32 << 20
	maxPackCacheOffset    = 1<<48 - 1

	// Direct-mapped per-worker block cache for unmapped packfiles (16 x 8 KiB =
	// 128 KiB/worker, lazily allocated). Limits each miss to an 8 KiB copyout.
	packSlotShift  = 13
	packSlotSize   = 1 << packSlotShift
	packSlotCount  = 16
	packSlotMask   = packSlotCount - 1
	packHeaderNeed = 48 // Max Git pack header: 10B varint + 32B SHA-256 base hash.
)

func packCacheKey(packIdx int, offset int64) (uint64, bool) {
	if packIdx < 0 || packIdx >= 1<<16 || offset < 0 || offset > maxPackCacheOffset {
		return 0, false
	}
	return uint64(packIdx)<<48 | uint64(offset), true
}

func wrapPackErr(kind string, id gitobj.Hash, err error) error {
	if errors.Is(err, gitpack.ErrLimit) {
		err = limitf("%s", err)
	}
	return fmt.Errorf("%s %s: %w", kind, id, err)
}

func (s *objectStorage) openPacks() error {
	type packCandidate struct {
		store     objectStore
		hex, path string
	}
	var candidates []packCandidate
	hashLen := s.hashSize * 2
	for _, store := range s.objectStores {
		entries, err := gitfs.ReadDir(store.root, "pack")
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
			rest, ok := strings.CutPrefix(entry.Name(), "pack-")
			if !ok {
				continue
			}
			if hex, ok := strings.CutSuffix(rest, ".promisor"); ok {
				if gitobj.IsHash(hex) && len(hex) == hashLen {
					s.partialClone = true
				}
			} else if hex, ok := strings.CutSuffix(rest, ".idx"); ok {
				if !gitobj.IsHash(hex) || len(hex) != hashLen {
					return errors.New("invalid pack filename")
				}
				candidates = append(candidates, packCandidate{store: store, hex: hex, path: "pack/pack-" + hex})
			}
		}
	}
	usePool := len(candidates) > directPackLimit
	var mappedSmallBytes int64
	for _, cand := range candidates {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		p, mapped, err := s.openPack(cand.store, cand.path, gitobj.NewHash(cand.hex), len(s.packs), usePool, mappedSmallBytes)
		if err != nil {
			return err
		}
		mappedSmallBytes += mapped
		s.packs = append(s.packs, p)
	}
	return nil
}

func (s *objectStorage) openPack(store objectStore, path string, id gitobj.Hash, idxNum int, usePool bool, mappedSmallBytes int64) (*objectPack, int64, error) {
	idxFile, err := store.openPack(path+".idx", usePool, true)
	if err != nil {
		return nil, 0, err
	}
	index, err := gitobj.OpenIndex(s.ctx, idxFile, id)
	if err != nil {
		idxFile.Close()
		return nil, 0, err
	}
	mmapPack := false
	if info, err := store.root.Stat(path + ".pack"); err == nil && info.Mode().IsRegular() {
		sz := info.Size()
		mmapPack = sz > 0 && sz <= smallPackMmapMaxBytes && mappedSmallBytes+sz <= smallPackMmapTotalMax
	}
	f, err := store.openPack(path+".pack", usePool, mmapPack)
	if err != nil {
		index.Close()
		return nil, 0, err
	}
	fail := func(err error) (*objectPack, int64, error) {
		f.Close()
		index.Close()
		return nil, 0, err
	}
	end := f.Size()
	p := &objectPack{idx: idxNum, index: index, file: f, data: nil, end: end - int64(id.Size()), hashSize: id.Size()}
	var mapped int64
	if bf, isMapped := f.(interface{ Bytes() []byte }); isMapped && int64(len(bf.Bytes())) == end {
		p.data, mapped = bf.Bytes(), end
	}
	var header [12]byte
	var footer [32]byte
	if p.end < 12 {
		return fail(errors.New("invalid git pack header"))
	}
	if _, err := f.ReadAt(header[:], 0); err != nil {
		return fail(err)
	}
	if ver := binary.BigEndian.Uint32(header[4:8]); string(header[:4]) != "PACK" || (ver != 2 && ver != 3) {
		return fail(errors.New("invalid git pack header"))
	}
	if int64(binary.BigEndian.Uint32(header[8:])) != index.Count() {
		return fail(errors.New("git pack/index object count mismatch"))
	}
	if _, err := f.ReadAt(footer[:id.Size()], p.end); err != nil {
		return fail(err)
	}
	if id.Compare(footer[:id.Size()]) != 0 {
		return fail(errors.New("git pack/index checksum mismatch"))
	}
	return p, mapped, nil
}

type packStream struct {
	prefix   []byte
	inf      *packInflater
	pack     *objectPack
	off      int64
	useSlots bool
}

func (s *packStream) Read(b []byte) (int, error) {
	if len(s.prefix) > 0 {
		n := copy(b, s.prefix)
		s.prefix = s.prefix[n:]
		return n, nil
	}
	rem := s.pack.end - s.off
	if rem <= 0 {
		return 0, io.EOF
	}
	if s.useSlots {
		idx, pos, err := s.inf.loadSlot(s.pack, s.off)
		if err != nil {
			return 0, err
		}
		n := copy(b, s.inf.slotSlice(idx, pos))
		s.off += int64(n)
		return n, nil
	}
	n, err := s.pack.file.ReadAt(b[:min(int64(len(b)), rem)], s.off)
	s.off += int64(n)
	if n > 0 && errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

type packSlot struct {
	pack *objectPack
	off  int64
	n    int
}

// packInflater holds per-worker pack reading and zlib decompression state.
// Unmapped packs use a 16x8 KiB direct-mapped pread cache (128 KiB/worker,
// zero locks, 8 KiB miss copyout) rather than anonymous-mmap PackWindows.
// Inflated records must feed *bytes.Reader or a pooled *bufio.Reader so
// klauspost/compress/zlib hits its fast huffmanBytesReader/huffmanBufioReader path.
type packInflater struct {
	slots           [packSlotCount]packSlot
	slotsBuf        []byte // Lazily allocated (128 KiB) only for unmapped packfiles.
	curSlot, curPos int
	stream          packStream
	mapped          bytes.Reader
	br              *bufio.Reader
	reader          io.ReadCloser
	buffer          [32 << 10]byte
}

func (p *packInflater) slotSlice(idx, start int) []byte {
	base := idx << packSlotShift
	return p.slotsBuf[base+start : base+p.slots[idx].n]
}

func (p *packInflater) releaseReaders() {
	p.mapped.Reset(nil)
	p.stream = packStream{prefix: nil, inf: nil, pack: nil, off: 0, useSlots: false}
	if p.br != nil {
		p.br.Reset(nil)
	}
}

func (p *packInflater) reset() {
	clear(p.slots[:])
	p.curSlot, p.curPos = 0, 0
	p.releaseReaders()
}

func (p *packInflater) loadSlot(pack *objectPack, offset int64) (int, int, error) {
	if offset < 0 || offset >= pack.end {
		return 0, 0, io.EOF
	}
	blockOff := offset &^ (packSlotSize - 1)
	idx := int((uint64(pack.idx)*0x9e3779b9 ^ uint64(blockOff>>packSlotShift)) & packSlotMask)
	slot := &p.slots[idx]
	if slot.pack != pack || slot.off != blockOff {
		if len(p.slotsBuf) < packSlotCount*packSlotSize {
			p.slotsBuf = make([]byte, packSlotCount*packSlotSize)
		}
		base, want := idx<<packSlotShift, min(int64(packSlotSize), pack.end-blockOff)
		n, err := pack.file.ReadAt(p.slotsBuf[base:base+int(want)], blockOff)
		if int64(n) < want || (err != nil && !errors.Is(err, io.EOF)) {
			*slot = packSlot{pack: nil, off: 0, n: 0}
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return 0, 0, err
		}
		slot.pack, slot.off, slot.n = pack, blockOff, n
	}
	return idx, int(offset - blockOff), nil
}

func (p *packInflater) seek(pack *objectPack, offset int64) error {
	if pack.data != nil {
		if offset < 0 || offset >= pack.end {
			return io.EOF
		}
		p.mapped.Reset(pack.data[offset:pack.end])
		return nil
	}
	idx, pos, err := p.loadSlot(pack, offset)
	if err == nil {
		p.curSlot, p.curPos = idx, pos
	}
	return err
}

func (p *packInflater) readHeader(pack *objectPack, offset, limit int64) (gitpack.Header, error) {
	if pack.data != nil {
		data := pack.data[offset:pack.end]
		h, n, err := gitpack.ReadHeaderBytes(data, offset, pack.hashSize, limit)
		if err == nil {
			p.mapped.Reset(data[n:])
		}
		return h, err
	}
	idx, pos, err := p.loadSlot(pack, offset)
	if err != nil {
		return gitpack.Header{}, err
	}
	slot := &p.slots[idx]
	avail := slot.n - pos
	if avail >= packHeaderNeed || slot.off+int64(slot.n) == pack.end {
		h, n, err := gitpack.ReadHeaderBytes(p.slotSlice(idx, pos), offset, pack.hashSize, limit)
		if err == nil {
			p.curSlot, p.curPos = idx, pos+n
		}
		return h, err
	}
	var hdrBuf [packHeaderNeed]byte
	copy(hdrBuf[:avail], p.slotSlice(idx, pos))
	nextIdx, _, err := p.loadSlot(pack, slot.off+int64(slot.n))
	if err != nil {
		return gitpack.Header{}, err
	}
	h, n, err := gitpack.ReadHeaderBytes(hdrBuf[:avail+copy(hdrBuf[avail:], p.slotSlice(nextIdx, 0))], offset, pack.hashSize, limit)
	if err != nil {
		return h, err
	}
	if n < avail {
		p.curSlot, p.curPos = idx, pos+n
	} else {
		p.curSlot, p.curPos = nextIdx, n-avail
	}
	return h, nil
}

func (p *packInflater) dataOffset(pack *objectPack) int64 {
	if pack.data != nil {
		return pack.end - int64(p.mapped.Len())
	}
	return p.slots[p.curSlot].off + int64(p.curPos)
}

func (p *packInflater) streamFor(pack *objectPack, useSlots bool) io.Reader {
	if pack.data != nil {
		return &p.mapped
	}
	if p.br == nil {
		p.br = bufio.NewReaderSize(nil, 64<<10)
	}
	slot := &p.slots[p.curSlot]
	p.stream = packStream{
		prefix: p.slotSlice(p.curSlot, p.curPos), inf: p, pack: pack,
		off: slot.off + int64(slot.n), useSlots: useSlots,
	}
	p.br.Reset(&p.stream)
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

func (p *packInflater) inflateFrom(ctx context.Context, r io.Reader, size int) (string, error) {
	if err := p.resetZlib(r); err != nil {
		return "", err
	}
	raw, err := p.readBody(ctx, size, nil)
	return raw, errors.Join(err, p.reader.Close())
}

func (p *packInflater) inflateReader(ctx context.Context, pack *objectPack, size int) (string, error) {
	if pack.data == nil && size <= 64<<10 {
		slot, rem := &p.slots[p.curSlot], p.slotSlice(p.curSlot, p.curPos)
		atEnd := slot.off+int64(slot.n) == pack.end
		if atEnd || len(rem) >= max(size/4+64, 128) {
			p.mapped.Reset(rem)
			if raw, err := p.inflateFrom(ctx, &p.mapped, size); err == nil || atEnd || ctx.Err() != nil {
				return raw, err
			}
		}
	}
	return p.inflateFrom(ctx, p.streamFor(pack, size <= 32<<10), size)
}

func (p *packInflater) inflateSniffed(ctx context.Context, pack *objectPack, size int, skip binarySkipPolicy, gate func(int64) error) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := p.resetZlib(p.streamFor(pack, false)); err != nil {
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = p.reader.Close()
		}
	}()
	sniff := p.buffer[:min(size, binarySniffBytes)]
	if _, err := io.ReadFull(p.reader, sniff); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return "", errors.New("git packed object size mismatch")
		}
		return "", err
	}
	if skip.skipBinary(sniff) {
		return "", errSkippedBinary
	}
	if err := gate(int64(size)); err != nil {
		return "", err
	}
	raw, err := p.readBody(ctx, size, sniff)
	closed = true
	return raw, errors.Join(err, p.reader.Close())
}

// readBody reads through EOF to verify zlib's checksum.
func (p *packInflater) readBody(ctx context.Context, size int, prefix []byte) (string, error) {
	var out strings.Builder
	out.Grow(size)
	out.Write(prefix)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remaining := size - out.Len()
		n, err := p.reader.Read(p.buffer[:min(len(p.buffer), remaining+1)])
		if err != nil && err != io.EOF {
			return "", err
		}
		if n > remaining || (err == io.EOF && n < remaining) {
			return "", errors.New("git packed object size mismatch")
		}
		out.Write(p.buffer[:n])
		if err == io.EOF {
			return out.String(), nil
		}
	}
}

func (p binarySkipPolicy) skipBinary(prefix []byte) bool {
	nul := bytes.IndexByte(prefix, 0)
	if nul < 0 {
		return false
	}
	if p.checkArchive && filesystem.MaybeBuiltinArchive(p.path, unsafe.String(unsafe.SliceData(prefix), len(prefix))) {
		return false
	}
	// If the first NUL lands near the tail of a full sniff window (e.g. a
	// mixed UTF-8/UTF-16 file starting its UTF-16 section near byte 8000,
	// including with a leading CJK comment), let decodeText inspect the full
	// blob instead of prematurely skipping it.
	if len(prefix) == binarySniffBytes && nul >= len(prefix)-256 {
		return false
	}
	return blutf16.DetectPrefix(prefix, len(prefix) == binarySniffBytes).Encoding == blutf16.None
}

var (
	globalPackInflaters = sync.Pool{New: func() any { return new(packInflater) }}
	deltaChains         = sync.Pool{New: func() any { return new(gitpack.DeltaChain) }}
)

func (s *objectStorage) getInflater() *packInflater {
	if v := s.inflaters.Get(); v != nil {
		return v.(*packInflater)
	}
	return globalPackInflaters.Get().(*packInflater)
}

func (s *objectStorage) putInflater(p *packInflater) {
	p.releaseReaders()
	s.inflaters.Put(p)
}

func (s *objectStorage) drainInflaters() {
	for v := s.inflaters.Get(); v != nil; v = s.inflaters.Get() {
		p := v.(*packInflater)
		p.reset()
		globalPackInflaters.Put(p)
	}
}

// readPacked reconstructs a packed object by walking delta headers down to a
// cached or undeltified base (keying OFS_DELTA bases directly by pack offset
// without a reverse index), then inflating and applying deltas back up.
func (s *objectStorage) readPacked(p *objectPack, offset int64, id gitobj.Hash, cacheLeaf bool, skip binarySkipPolicy) (*storedObject, error) {
	type link struct {
		pack                   *objectPack
		offset, dataOffset, sz int64
	}
	var chain []link
	var base *storedObject
	var heldWeight int64
	inf := s.getInflater()
	defer func() {
		s.putInflater(inf)
		if heldWeight > 0 {
			s.largeSem.Release(heldWeight)
		}
	}()
	gateLarge := func(n int64) error {
		if s.largeSem == nil || n < largeObjectGateBytes {
			return nil
		}
		want := int64(1)
		if n >= hugeObjectGateBytes {
			want = 2
		}
		if heldWeight >= want {
			return nil
		}
		if heldWeight > 0 {
			s.largeSem.Release(heldWeight)
			heldWeight = 0
		}
		if err := s.largeSem.Acquire(s.ctx, want); err != nil {
			return err
		}
		heldWeight = want
		return nil
	}

	work, curPack, curOff := float64(0), p, offset
	for base == nil {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if len(chain) > 0 {
			if base, _ = s.objects.GetPacked(curPack.idx, curOff); base != nil {
				work = min(base.work, inflateWork*float64(len(base.raw)))
				break
			}
		}
		if curOff < 12 || curOff >= curPack.end {
			return nil, fmt.Errorf("pack object %s: git pack offset out of bounds", id)
		}
		hdr, err := inf.readHeader(curPack, curOff, s.limit)
		if err != nil {
			return nil, wrapPackErr("pack object", id, err)
		}
		if !hdr.Type.IsDelta() {
			isDeltaBase := len(chain) > 0
			sniffBlob := !isDeltaBase && skip.enabled && hdr.Type == gitobj.BlobObject
			if sniffBlob && skip.maxBlobBytes > 0 && hdr.Size > skip.maxBlobBytes {
				return nil, limitf("blob %s size %d exceeds limit %d", id, hdr.Size, skip.maxBlobBytes)
			}
			var raw string
			if sniffBlob && hdr.Size > 64<<10 {
				if raw, err = inf.inflateSniffed(s.ctx, curPack, int(hdr.Size), skip, gateLarge); errors.Is(err, errSkippedBinary) {
					return nil, err
				}
			} else if err = gateLarge(hdr.Size); err == nil {
				raw, err = inf.inflateReader(s.ctx, curPack, int(hdr.Size))
			}
			if err != nil {
				return nil, wrapPackErr("pack object", id, err)
			}
			w, baseID := inflateWork*float64(len(raw)), id
			if isDeltaBase {
				w, baseID = w*2, gitobj.ZeroHash
			}
			base = &storedObject{id: baseID, kind: hdr.Type, raw: raw, work: w}
			if isDeltaBase || (cacheLeaf && hdr.Type != gitobj.CommitObject) {
				s.objects.PutPacked(curPack.idx, curOff, base)
			}
			work = base.work
			break
		}
		if len(chain) == maxDeltaChain {
			return nil, fmt.Errorf("git delta chain for %s exceeds %d links", id, maxDeltaChain)
		}
		chain = append(chain, link{pack: curPack, offset: curOff, dataOffset: inf.dataOffset(curPack), sz: hdr.Size})
		if hdr.Type == gitobj.OFSDeltaObject {
			curOff = hdr.BaseOffset
			continue
		}
		nextPack, nextOffset, err := s.locate(hdr.BaseID)
		if err != nil {
			return nil, err
		}
		if nextPack == nil {
			if o, ok := s.objects.Get(hdr.BaseID); ok {
				base, _ = o.(*storedObject)
			}
			if base == nil {
				if base, err = s.readLoose(hdr.BaseID, true); err != nil {
					return nil, err
				}
			}
			work = 2 * inflateWork * float64(len(base.raw))
			break
		}
		curPack, curOff = nextPack, nextOffset
	}
	if len(chain) == 0 {
		return base.withID(id), nil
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
			if cached, ok := s.objects.GetPacked(l.pack.idx, l.offset); ok {
				base = cached
				versions.Reset(base.raw)
				work = min(base.work, inflateWork*float64(len(base.raw)))
				continue
			}
		}
		if err := gateLarge(l.sz); err != nil {
			return nil, err
		}
		if l.dataOffset < 12 || l.dataOffset >= l.pack.end {
			return nil, fmt.Errorf("pack object %s: git pack offset out of bounds", id)
		}
		if err := inf.seek(l.pack, l.dataOffset); err != nil {
			return nil, wrapPackErr("pack object", id, err)
		}
		deltaRaw, err := inf.inflateReader(s.ctx, l.pack, int(l.sz))
		if err != nil {
			return nil, wrapPackErr("pack object", id, err)
		}
		targetSize, err := versions.TargetSize(deltaRaw, s.limit)
		if err != nil {
			return nil, wrapPackErr("delta", id, err)
		}
		// On the final link of a large blob delta, enforce maxBlobBytes and
		// sniff the leading binarySniffBytes before allocating the full target.
		if i == 0 && skip.enabled && base.kind == gitobj.BlobObject {
			if skip.maxBlobBytes > 0 && int64(targetSize) > skip.maxBlobBytes {
				return nil, limitf("blob %s size %d exceeds limit %d", id, targetSize, skip.maxBlobBytes)
			}
			if targetSize >= deltaSniffMinBytes {
				var sniff [binarySniffBytes]byte
				if _, n, serr := versions.SniffPrefix(s.ctx, deltaRaw, s.limit, sniff[:]); serr != nil {
					return nil, wrapPackErr("delta", id, serr)
				} else if skip.skipBinary(sniff[:n]) {
					return nil, errSkippedBinary
				}
			}
		}
		if err := gateLarge(int64(targetSize)); err != nil {
			return nil, err
		}
		// Checkpoint every 8 deltas to bound borrowed span chains without
		// evicting active bases on every intermediate version.
		checkpoint := i%8 == 0
		if err := versions.Apply(s.ctx, deltaRaw, s.limit, checkpoint); err != nil {
			return nil, wrapPackErr("delta", id, err)
		}
		work += inflateWork * float64(len(deltaRaw))
		if raw, ready := versions.Text(); ready {
			work += float64(len(raw))
			objID := id
			if i > 0 {
				objID = gitobj.ZeroHash
			}
			base = &storedObject{id: objID, kind: base.kind, raw: raw, work: work}
			if (i > 0 || (cacheLeaf && base.kind != gitobj.CommitObject)) && (checkpoint || len(raw) < 256<<10) {
				s.objects.PutPacked(l.pack.idx, l.offset, base)
			}
		}
	}
	return base.withID(id), nil
}
