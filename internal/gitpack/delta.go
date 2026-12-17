// Package gitpack contains bounded Git pack decoding shared by fetching and scanning.
package gitpack

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

// ErrLimit reports that reconstructing an object would exceed the caller's budget.
var ErrLimit = errors.New("git pack limit exceeded")

type deltaProgram struct {
	code           string
	source, target int
}

func parseDelta(source int, delta string, limit int64) (deltaProgram, error) {
	readSize := func() (uint64, error) {
		var n uint64
		for shift := uint(0); shift < 63 && len(delta) > 0; shift += 7 {
			b := delta[0]
			delta = delta[1:]
			n |= uint64(b&127) << shift
			if b&128 == 0 {
				return n, nil
			}
		}
		return 0, errors.New("invalid Git delta size")
	}
	sourceSize, err := readSize()
	if err != nil {
		return deltaProgram{}, err
	}
	if sourceSize != uint64(source) {
		return deltaProgram{}, errors.New("git delta base size mismatch")
	}
	targetSize, err := readSize()
	if err != nil {
		return deltaProgram{}, err
	}
	if limit < 0 || targetSize > uint64(limit) || targetSize > uint64(int(^uint(0)>>1)) {
		return deltaProgram{}, fmt.Errorf("%w: delta size %d exceeds reconstruction limit %d", ErrLimit, targetSize, limit)
	}
	return deltaProgram{code: delta, source: source, target: int(targetSize)}, nil
}

const (
	deltaPrevalidateThreshold = 256 << 10
	deltaCopyChunkSize        = 256 << 10
)

// walk verifies every instruction and, when visit is non-nil, streams copied
// and literal slices in order. A nil visitor validates the declared output
// size before allocating it.
func (p deltaProgram) walk(ctx context.Context, base string, pieces []deltaPiece, visit func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	remaining := uint64(p.target)
	source := uint64(p.source)
	code := p.code
	n := len(code)
	for i, ops := 0, 0; i < n; ops++ {
		if ops&1023 == 1023 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		cmd := code[i]
		i++
		var size uint64
		if cmd&0x80 != 0 {
			if n-i < bits.OnesCount8(cmd&0x7f) {
				return errors.New("truncated Git delta copy")
			}
			var offset uint64
			if cmd&0x01 != 0 {
				offset = uint64(code[i])
				i++
			}
			if cmd&0x02 != 0 {
				offset |= uint64(code[i]) << 8
				i++
			}
			if cmd&0x04 != 0 {
				offset |= uint64(code[i]) << 16
				i++
			}
			if cmd&0x08 != 0 {
				offset |= uint64(code[i]) << 24
				i++
			}
			if cmd&0x10 != 0 {
				size = uint64(code[i])
				i++
			}
			if cmd&0x20 != 0 {
				size |= uint64(code[i]) << 8
				i++
			}
			if cmd&0x40 != 0 {
				size |= uint64(code[i]) << 16
				i++
			}
			if size == 0 {
				size = 65536
			}
			if size > remaining || offset > source || size > source-offset {
				return errors.New("git delta copy out of bounds")
			}
			if visit != nil {
				var err error
				if len(pieces) != 0 {
					err = visitRange(pieces, int(offset), int(size), visit)
				} else {
					err = visit(base[offset : offset+size])
				}
				if err != nil {
					return err
				}
			}
		} else {
			size = uint64(cmd)
			if size == 0 || size > uint64(n-i) || size > remaining {
				return errors.New("invalid Git delta literal")
			}
			end := i + int(size)
			if visit != nil {
				if err := visit(code[i:end]); err != nil {
					return err
				}
			}
			i = end
		}
		remaining -= size
	}
	if remaining != 0 {
		return errors.New("git delta result size mismatch")
	}
	return nil
}

// ApplyDelta validates and applies a delta instruction stream against base.
// Large declared targets (>256 KiB) are pre-validated before allocating their
// result buffer so malformed packs cannot force huge allocations.
func ApplyDelta(ctx context.Context, base, delta string, limit int64) (string, error) {
	p, err := parseDelta(len(base), delta, limit)
	if err != nil {
		return "", err
	}
	return p.apply(ctx, base, nil)
}

func (p deltaProgram) apply(ctx context.Context, base string, pieces []deltaPiece) (string, error) {
	if p.target > deltaPrevalidateThreshold {
		if err := p.walk(ctx, "", nil, nil); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var out strings.Builder
	out.Grow(p.target)
	var copied int
	write := func(text string) error {
		if p.target <= deltaPrevalidateThreshold {
			out.WriteString(text)
			return nil
		}
		for len(text) > 0 {
			n := min(len(text), deltaCopyChunkSize-copied)
			out.WriteString(text[:n])
			text = text[n:]
			copied += n
			if copied == deltaCopyChunkSize {
				copied = 0
				if err := ctx.Err(); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := p.walk(ctx, base, pieces, write); err != nil {
		return "", err
	}
	return out.String(), nil
}
