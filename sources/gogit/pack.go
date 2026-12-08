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

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/betterleaks/betterleaks/v2/internal/gitpack"
	"github.com/klauspost/compress/zlib"
)

type objectPack struct {
	index *gitobj.Index
	file  interface {
		io.ReaderAt
		io.Closer
	}
	// data is the mapped pack, when mapping succeeded. Inflating from it
	// avoids copying compressed bytes through a buffered reader.
	data     []byte
	end      int64
	hashSize int
}

func (s *objectStorage) openPacks(fs readOnlyFS) error {
	for _, fs := range append([]readOnlyFS{fs}, s.alternates...) {
		entries, err := fs.ReadDir("objects/pack")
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
			id := gitobj.NewHash(hex)
			path := "objects/pack/pack-" + hex
			idx, err := fs.Open(path + ".idx")
			if err != nil {
				return err
			}
			rev, err := fs.Open(path + ".rev")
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

			f, err := fs.Open(path + ".pack")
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
			p := &objectPack{index: index, file: f, data: nil, end: end - int64(id.Size()), hashSize: id.Size()}
			if mapped, ok := f.(interface{ Bytes() []byte }); ok && int64(len(mapped.Bytes())) == end {
				p.data = mapped.Bytes()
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
	}
	return nil
}

func (s *objectStorage) closePacks() {
	s.disk.close()
	for _, p := range s.packs {
		p.index.Close()
		p.file.Close()
	}
	s.packs = nil
}

type packInflater struct {
	input  *bufio.Reader
	mapped bytes.Reader
	reader io.ReadCloser
	buffer [32 << 10]byte
}

var packInflaters = sync.Pool{New: func() any {
	return &packInflater{input: bufio.NewReaderSize(nil, 8192), mapped: bytes.Reader{}, reader: nil, buffer: [32 << 10]byte{}}
}}

// readPacked reconstructs a packed object. It walks the delta chain down to a
// cached or undeltified base reading only record headers, then inflates and
// applies one delta at a time back up. Chain depth costs one position per
// link. Large intermediate versions borrow ranges between checkpoints.
func (s *objectStorage) readPacked(p *objectPack, offset int64, id gitobj.Hash) (*storedObject, error) {
	type link struct {
		id         gitobj.Hash
		pack       *objectPack
		offset     int64
		dataOffset int64
		size       int64
	}
	var chain []link
	var base *storedObject
	// work is what the versions built since the last cached one cost,
	// including inflating a base read whole.
	work := float64(0)
	for base == nil {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if base = s.cached(id); base != nil {
			break
		}
		if o, ok := s.disk.get(id); ok {
			s.objects.Put(o)
			base = o
			break
		}
		var (
			kind       gitobj.ObjectType
			baseOffset int64
			baseID     gitobj.Hash
			dataOffset int64
			size       int64
			raw        string
			err        error
		)
		if p.data != nil {
			if offset < 12 || offset >= p.end {
				return nil, fmt.Errorf("pack object %s: git pack offset out of bounds", id)
			}
			var header gitpack.Header
			var headerLen int
			header, headerLen, err = gitpack.ReadHeaderBytes(p.data[offset:p.end], offset, p.hashSize, s.limit)
			if errors.Is(err, gitpack.ErrLimit) {
				err = limitf("%s", err)
			}
			if err != nil {
				return nil, fmt.Errorf("pack object %s: %w", id, err)
			}
			kind, baseOffset, baseID, size = header.Type, header.BaseOffset, header.BaseID, header.Size
			dataOffset = offset + int64(headerLen)
			if !kind.IsDelta() {
				raw, err = s.inflateMappedBody(p, dataOffset, size)
				if err != nil {
					return nil, fmt.Errorf("pack object %s: %w", id, err)
				}
			}
		} else {
			var e packEntry
			e, err = s.inflate(p, offset, false)
			if err != nil {
				return nil, fmt.Errorf("pack object %s: %w", id, err)
			}
			kind, baseOffset, baseID, raw = e.kind, e.baseOffset, e.baseID, e.raw
		}
		if !kind.IsDelta() {
			base = &storedObject{id: id, kind: kind, raw: raw, work: inflateWork * float64(len(raw))}
			s.keep(base)
			work = base.work
			break
		}
		if len(chain) == maxDeltaChain {
			return nil, fmt.Errorf("git delta chain for %s exceeds %d links", chain[0].id, maxDeltaChain)
		}
		chain = append(chain, link{id: id, pack: p, offset: offset, dataOffset: dataOffset, size: size})
		if kind == gitobj.OFSDeltaObject {
			offset = baseOffset
			if id, err = p.index.FindHash(offset); err != nil {
				return nil, err
			}
			continue
		}
		id = baseID
		next, nextOffset, err := s.locate(id)
		if err != nil {
			return nil, err
		}
		if next == nil {
			if base, err = s.readFallback(id); err != nil {
				return nil, err
			}
			work = inflateWork * float64(len(base.raw))
			break
		}
		p, offset = next, nextOffset
	}
	if len(chain) == 0 {
		return base, nil
	}
	inflater := packInflaters.Get().(*packInflater)
	defer func() {
		inflater.input.Reset(nil)
		inflater.mapped.Reset(nil)
		packInflaters.Put(inflater)
	}()
	var versions gitpack.DeltaChain
	versions.Reset(base.raw)
	for i := len(chain) - 1; i >= 0; i-- {
		l := chain[i]
		if len(base.raw) >= 64<<10 {
			if cached := s.cached(l.id); cached != nil {
				base = cached
				versions.Reset(base.raw)
				work = 0
				continue
			}
		}
		var deltaRaw string
		var err error
		if l.dataOffset > 0 {
			deltaRaw, err = s.inflateMappedBodyWith(inflater, l.pack, l.dataOffset, l.size)
		} else {
			var e packEntry
			e, err = s.inflateWith(inflater, l.pack, l.offset, true)
			deltaRaw = e.raw
		}
		if err != nil {
			return nil, fmt.Errorf("pack object %s: %w", l.id, err)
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
			base = &storedObject{id: l.id, kind: base.kind, raw: raw, work: work}
			if checkpoint || len(raw) < 256<<10 {
				s.keep(base)
			}
		}
	}
	return base, nil
}

// packEntry is one inflated pack record. Deltas name their base by offset
// (OFS) or by object ID (REF).
type packEntry struct {
	kind       gitobj.ObjectType
	baseOffset int64
	baseID     gitobj.Hash
	raw        string
}

func (s *objectStorage) inflateMappedBody(p *objectPack, dataOffset, size int64) (string, error) {
	inflater := packInflaters.Get().(*packInflater)
	defer func() {
		inflater.mapped.Reset(nil)
		packInflaters.Put(inflater)
	}()
	return s.inflateMappedBodyWith(inflater, p, dataOffset, size)
}

func (s *objectStorage) inflateMappedBodyWith(inflater *packInflater, p *objectPack, dataOffset, size int64) (string, error) {
	inflater.mapped.Reset(p.data[dataOffset:p.end])
	var err error
	if inflater.reader == nil {
		inflater.reader, err = zlib.NewReader(&inflater.mapped)
	} else {
		err = inflater.reader.(zlib.Resetter).Reset(&inflater.mapped, nil)
	}
	if err != nil {
		return "", err
	}
	raw, err := inflater.readBody(s.ctx, int(size))
	if closeErr := inflater.reader.Close(); err == nil {
		err = closeErr
	}
	return raw, err
}

// inflate reads the record at offset. A delta's instructions are inflated only
// when deltas is set; otherwise its header is enough to find the base.
func (s *objectStorage) inflate(p *objectPack, offset int64, deltas bool) (packEntry, error) {
	inflater := packInflaters.Get().(*packInflater)
	defer func() {
		inflater.input.Reset(nil)
		inflater.mapped.Reset(nil)
		packInflaters.Put(inflater)
	}()
	return s.inflateWith(inflater, p, offset, deltas)
}

func (s *objectStorage) inflateWith(inflater *packInflater, p *objectPack, offset int64, deltas bool) (packEntry, error) {
	var e packEntry
	if offset < 12 || offset >= p.end {
		return e, errors.New("git pack offset out of bounds")
	}
	var r interface {
		io.Reader
		io.ByteReader
	}
	if p.data != nil {
		inflater.mapped.Reset(p.data[offset:p.end])
		r = &inflater.mapped
	} else {
		inflater.input.Reset(io.NewSectionReader(p.file, offset, p.end-offset))
		r = inflater.input
	}
	header, err := gitpack.ReadHeader(r, offset, p.hashSize, s.limit)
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
	if inflater.reader == nil {
		inflater.reader, err = zlib.NewReader(r)
	} else {
		err = inflater.reader.(zlib.Resetter).Reset(r, nil)
	}
	if err != nil {
		return e, err
	}
	e.raw, err = inflater.readBody(s.ctx, int(size))
	if closeErr := inflater.reader.Close(); err == nil {
		err = closeErr
	}
	return e, err
}

// Read through EOF to verify zlib's checksum, even when the declared size
// has already been reached. Keep the builder and size accounting local.
func (p *packInflater) readBody(ctx context.Context, size int) (string, error) {
	var out strings.Builder
	out.Grow(size)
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
