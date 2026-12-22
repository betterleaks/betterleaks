package gitpack

import (
	"errors"
	"fmt"
	"io"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
)

// Header describes one packed record. Size is the inflated record size; for a
// delta it measures the instruction stream, not the reconstructed object.
type Header struct {
	Type       gitobj.ObjectType
	Size       int64
	BaseOffset int64
	BaseID     gitobj.Hash
}

type headerReader = interface {
	io.Reader
	io.ByteReader
}

func nextHeaderByte(r headerReader, data []byte, pos int) (byte, int, error) {
	if r == nil {
		if pos >= len(data) {
			return 0, pos, io.EOF
		}
		return data[pos], pos + 1, nil
	}
	b, err := r.ReadByte()
	return b, pos, err
}

// ReadHeader validates sizes and OFS distances before callers inflate or allocate.
func ReadHeader(r headerReader, offset int64, hashSize int, limit int64) (Header, error) {
	h, _, err := readHeader(r, nil, offset, hashSize, limit)
	return h, err
}

// ReadHeaderBytes parses a pack record header directly from data starting at
// offset, avoiding io.ByteReader interface dispatch. It validates sizes and OFS
// distances identically to ReadHeader and returns the header, consumed byte
// count, and any error.
func ReadHeaderBytes(data []byte, offset int64, hashSize int, limit int64) (Header, int, error) {
	return readHeader(nil, data, offset, hashSize, limit)
}

func readHeader(r headerReader, data []byte, offset int64, hashSize int, limit int64) (Header, int, error) {
	if offset < 12 || (hashSize != 20 && hashSize != 32) || limit < 0 {
		return Header{}, 0, errors.New("invalid Git pack header parameters")
	}
	limit = min(limit, int64(int(^uint(0)>>1)))
	b, pos, err := nextHeaderByte(r, data, 0)
	if err != nil {
		return Header{}, 0, err
	}
	var h Header
	h.Type = gitobj.ObjectType((b >> 4) & 7)
	if !h.Type.Valid() {
		return Header{}, 0, errors.New("invalid Git pack object type")
	}
	size := uint64(b & 15)
	for shift := uint(4); b&128 != 0; shift += 7 {
		if shift >= 63 {
			return Header{}, 0, errors.New("git pack object size overflow")
		}
		if b, pos, err = nextHeaderByte(r, data, pos); err != nil {
			return Header{}, 0, err
		}
		if uint64(b&127) > uint64(limit)>>shift {
			return Header{}, 0, fmt.Errorf("%w: packed object exceeds reconstruction limit %d", ErrLimit, limit)
		}
		size |= uint64(b&127) << shift
	}
	if size > uint64(limit) {
		return Header{}, 0, fmt.Errorf("%w: packed object size %d exceeds reconstruction limit %d", ErrLimit, size, limit)
	}
	h.Size = int64(size)
	switch h.Type {
	case gitobj.OFSDeltaObject:
		if b, pos, err = nextHeaderByte(r, data, pos); err != nil {
			return Header{}, 0, err
		}
		distance := uint64(b & 127)
		for b&128 != 0 {
			if distance+1 > uint64(offset)>>7 {
				return Header{}, 0, errors.New("git delta offset out of bounds")
			}
			if b, pos, err = nextHeaderByte(r, data, pos); err != nil {
				return Header{}, 0, err
			}
			distance = ((distance + 1) << 7) | uint64(b&127)
		}
		if distance == 0 || distance > uint64(offset-12) {
			return Header{}, 0, errors.New("git delta offset out of bounds")
		}
		h.BaseOffset = offset - int64(distance)
	case gitobj.REFDeltaObject:
		if r != nil {
			var id gitobj.Hash
			id.ResetBySize(hashSize)
			if _, err = id.ReadFrom(r); err != nil {
				return Header{}, 0, err
			}
			h.BaseID = id
		} else {
			rem := len(data) - pos
			if rem == 0 {
				return Header{}, 0, io.EOF
			}
			if rem < hashSize {
				return Header{}, 0, io.ErrUnexpectedEOF
			}
			h.BaseID.ResetBySize(hashSize)
			_, _ = h.BaseID.Write(data[pos : pos+hashSize])
			pos += hashSize
		}
	}
	return h, pos, nil
}
