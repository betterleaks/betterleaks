package gitpack

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/stretchr/testify/require"
)

type cancelCopyContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelCopyContext) Err() error {
	c.checks--
	if c.checks == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestApplyDeltaCancellationDuringCopy(t *testing.T) {
	base := strings.Repeat("x", 4<<20)
	delta := binary.AppendUvarint(nil, uint64(len(base)))
	delta = binary.AppendUvarint(delta, uint64(len(base)))
	delta = append(delta, 0xc0, 64) // One instruction copies 64 << 16 bytes.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Four checks precede copying; cancel after the first 32 KiB chunk.
	counted := &cancelCopyContext{Context: ctx, cancel: cancel, checks: 6}
	got, err := ApplyDelta(counted, base, string(delta), int64(len(base)))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, got)
}

func TestDeltaChainAcrossBorrowedRanges(t *testing.T) {
	// Rotate binary data and insert fresh literals. Later copies cross the
	// boundaries of older edits and can move backwards in their source.
	random := rand.New(rand.NewPCG(21, 73))
	want := strings.Repeat("π\x00\xff\t\r\n", 48<<10)
	var chain DeltaChain
	chain.Reset(want)
	for i := range 64 {
		pivot := 1 + random.IntN(len(want)-1)
		literal := []byte{byte(i), 0xff, 0}
		program := binary.AppendUvarint(nil, uint64(len(want)))
		program = binary.AppendUvarint(program, uint64(len(want)+len(literal)))
		program = appendTestCopy(program, pivot, len(want)-pivot)
		program = append(program, byte(len(literal)))
		program = append(program, literal...)
		program = appendTestCopy(program, 0, pivot)
		want = want[pivot:] + string(literal) + want[:pivot]
		checkpoint := i%8 == 7
		require.NoError(t, chain.Apply(t.Context(), string(program), 1<<20, checkpoint))
		got, ready := chain.Text()
		require.Equal(t, checkpoint, ready)
		if ready {
			require.Equal(t, want, got)
		}
	}
}

func TestFragmentedDeltaFallsBackAndValidatesTail(t *testing.T) {
	base := strings.Repeat("b", 256<<10)
	const inserts = 3000
	program := binary.AppendUvarint(nil, uint64(len(base)))
	program = binary.AppendUvarint(program, uint64(len(base)+inserts))
	program = append(program, strings.Repeat("\x01a", inserts)...)
	program = appendTestCopy(program, 0, len(base))
	var chain DeltaChain
	chain.Reset(base)
	require.NoError(t, chain.Apply(t.Context(), string(program), 1<<20, false))
	got, ready := chain.Text()
	require.True(t, ready)
	require.Equal(t, strings.Repeat("a", inserts)+base, got)
	chain.Reset(base)
	require.Error(t, chain.Apply(t.Context(), string(append(program, 0)), 1<<20, false))
	chain.Reset(base)
	require.ErrorIs(t, chain.Apply(t.Context(), string(program), int64(len(base)), false), ErrLimit)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, chain.Apply(ctx, string(program), 1<<20, false), context.Canceled)
}

func TestLargeDeltaReadsBorrowedRanges(t *testing.T) {
	base := strings.Repeat("abcdef012345", 32<<10)
	pivot := len(base)/2 + 1
	first := binary.AppendUvarint(nil, uint64(len(base)))
	first = binary.AppendUvarint(first, uint64(len(base)+3))
	first = appendTestCopy(first, pivot, len(base)-pivot)
	first = append(first, 3, 'x', 'y', 'z')
	first = appendTestCopy(first, 0, pivot)
	rotated := base[pivot:] + "xyz" + base[:pivot]

	var chain DeltaChain
	chain.Reset(base)
	require.NoError(t, chain.Apply(t.Context(), string(first), 1<<20, false))
	_, ready := chain.Text()
	require.False(t, ready)

	// Cancel a checkpoint in the middle of copying borrowed bytes. Five checks
	// precede copying; the sixth fires after 256 KiB of borrowed bytes (after
	// copying the first two pieces and before the third). The next delta still
	// names the previous version as its base.
	checkpoint := binary.AppendUvarint(nil, uint64(len(rotated)))
	checkpoint = binary.AppendUvarint(checkpoint, uint64(len(rotated)+1))
	checkpoint = appendTestCopy(checkpoint, 0, len(rotated))
	checkpoint = append(checkpoint, 1, '!')
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	counted := &cancelCopyContext{Context: ctx, cancel: cancel, checks: 6}
	require.ErrorIs(t, chain.Apply(counted, string(checkpoint), 1<<20, true), context.Canceled)

	// Force contiguous output with a large literal stream. Both copies
	// cross the inserted text, and the second starts before the first.
	literal := strings.Repeat("L", 127)
	const repeats = 520
	want := rotated[100:] + strings.Repeat(literal, repeats) + rotated[:pivot+10]
	next := binary.AppendUvarint(nil, uint64(len(rotated)))
	next = binary.AppendUvarint(next, uint64(len(want)))
	next = appendTestCopy(next, 100, len(rotated)-100)
	for range repeats {
		next = append(next, byte(len(literal)))
		next = append(next, literal...)
	}
	next = appendTestCopy(next, 0, pivot+10)
	require.Error(t, chain.Apply(t.Context(), string(next)+"\x00", 1<<20, true))
	require.NoError(t, chain.Apply(t.Context(), string(next), 1<<20, true))
	got, ready := chain.Text()
	require.True(t, ready)
	require.Equal(t, want, got)
}

// A Git copy opcode can carry four little-endian offset bytes and three length bytes.
func appendTestCopy(dst []byte, offset, size int) []byte {
	dst = append(dst, 0xff)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(offset))
	return append(dst, byte(size), byte(size>>8), byte(size>>16))
}

func appendPackHeader(kind gitobj.ObjectType, size uint64) []byte {
	b := byte(kind&7)<<4 | byte(size&15)
	size >>= 4
	if size > 0 {
		b |= 0x80
	}
	out := []byte{b}
	for size > 0 {
		next := byte(size & 0x7f)
		size >>= 7
		if size > 0 {
			next |= 0x80
		}
		out = append(out, next)
	}
	return out
}

func appendOFSDistance(dst []byte, dist uint64) []byte {
	var rev [10]byte
	n := 0
	rev[n] = byte(dist & 0x7f)
	n++
	for dist >>= 7; dist > 0; dist >>= 7 {
		dist--
		rev[n] = byte(dist&0x7f) | 0x80
		n++
	}
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, rev[i])
	}
	return dst
}

func TestReadHeaderBytesMatchesReadHeader(t *testing.T) {
	sha1Hash := bytes.Repeat([]byte{0xab}, 20)
	sha256Hash := bytes.Repeat([]byte{0xcd}, 32)
	trailing := []byte{0x78, 0x9c, 0x01, 0x02, 0x03}

	type testCase struct {
		name     string
		data     []byte
		offset   int64
		hashSize int
		limit    int64
	}

	var cases []testCase

	// All non-delta types with various sizes and trailing payload bytes.
	for _, kind := range []gitobj.ObjectType{
		gitobj.CommitObject,
		gitobj.TreeObject,
		gitobj.BlobObject,
		gitobj.TagObject,
	} {
		for _, size := range []uint64{0, 1, 15, 16, 127, 128, 16384, 1<<20 + 7} {
			hdr := append(appendPackHeader(kind, size), trailing...)
			cases = append(cases, testCase{
				name:     kind.String(),
				data:     hdr,
				offset:   12,
				hashSize: 20,
				limit:    1 << 24,
			})
		}
	}

	// OFS deltas across 1-byte, 2-byte, 3-byte distances and exact offset-12 bound.
	for _, tc := range []struct {
		offset int64
		dist   uint64
	}{
		{offset: 13, dist: 1},
		{offset: 100, dist: 88}, // exact offset - 12
		{offset: 1000, dist: 127},
		{offset: 1000, dist: 128},
		{offset: 100000, dist: 16512},
		{offset: 1 << 40, dist: 1<<30 + 12345},
	} {
		hdr := appendPackHeader(gitobj.OFSDeltaObject, 42)
		hdr = appendOFSDistance(hdr, tc.dist)
		hdr = append(hdr, trailing...)
		cases = append(cases, testCase{
			name:     "ofs-valid",
			data:     hdr,
			offset:   tc.offset,
			hashSize: 20,
			limit:    1 << 20,
		})
	}

	// REF deltas for SHA-1 and SHA-256.
	cases = append(cases,
		testCase{
			name:     "ref-sha1",
			data:     append(append(appendPackHeader(gitobj.REFDeltaObject, 123), sha1Hash...), trailing...),
			offset:   12,
			hashSize: 20,
			limit:    1 << 20,
		},
		testCase{
			name:     "ref-sha256",
			data:     append(append(appendPackHeader(gitobj.REFDeltaObject, 9999), sha256Hash...), trailing...),
			offset:   12,
			hashSize: 32,
			limit:    1 << 20,
		},
		testCase{
			name:     "ref-sha1-exact-no-trailing",
			data:     append(appendPackHeader(gitobj.REFDeltaObject, 5), sha1Hash...),
			offset:   12,
			hashSize: 20,
			limit:    1 << 20,
		},
		testCase{
			name:     "ref-sha256-exact-no-trailing",
			data:     append(appendPackHeader(gitobj.REFDeltaObject, 5), sha256Hash...),
			offset:   12,
			hashSize: 32,
			limit:    1 << 20,
		},
	)

	// Parameter errors.
	cases = append(cases,
		testCase{name: "offset-too-small", data: []byte{0x10}, offset: 11, hashSize: 20, limit: 100},
		testCase{name: "offset-negative", data: []byte{0x10}, offset: -1, hashSize: 20, limit: 100},
		testCase{name: "bad-hash-size-0", data: []byte{0x10}, offset: 12, hashSize: 0, limit: 100},
		testCase{name: "bad-hash-size-16", data: []byte{0x10}, offset: 12, hashSize: 16, limit: 100},
		testCase{name: "bad-hash-size-64", data: []byte{0x10}, offset: 12, hashSize: 64, limit: 100},
		testCase{name: "negative-limit", data: []byte{0x10}, offset: 12, hashSize: 20, limit: -1},
	)

	// Invalid object types, empty/nil input, limits, overflows.
	cases = append(cases,
		testCase{name: "nil-data", data: nil, offset: 12, hashSize: 20, limit: 100},
		testCase{name: "empty-data", data: []byte{}, offset: 12, hashSize: 20, limit: 100},
		testCase{name: "invalid-type-0", data: []byte{0x00}, offset: 12, hashSize: 20, limit: 100},
		testCase{name: "type-5", data: []byte{0x50}, offset: 12, hashSize: 20, limit: 100},
		testCase{name: "limit-zero-size-zero", data: []byte{0x10}, offset: 12, hashSize: 20, limit: 0},
		testCase{name: "limit-zero-size-one", data: []byte{0x11}, offset: 12, hashSize: 20, limit: 0},
		testCase{name: "limit-zero-redundant-zero", data: []byte{0x90, 0x00}, offset: 12, hashSize: 20, limit: 0},
		testCase{name: "limit-zero-continuation-nonzero", data: []byte{0x90, 0x01}, offset: 12, hashSize: 20, limit: 0},
		testCase{name: "limit-exact", data: appendPackHeader(gitobj.BlobObject, 1024), offset: 12, hashSize: 20, limit: 1024},
		testCase{name: "limit-exceeded-post-loop", data: appendPackHeader(gitobj.BlobObject, 1025), offset: 12, hashSize: 20, limit: 1024},
		testCase{name: "limit-exceeded-in-loop", data: appendPackHeader(gitobj.BlobObject, 1<<20), offset: 12, hashSize: 20, limit: 1024},
		testCase{name: "limit-maxint64", data: appendPackHeader(gitobj.BlobObject, 1<<30), offset: 12, hashSize: 20, limit: math.MaxInt64},
		// 10 continuation bytes -> shift reaches 67 (>= 63) before trying to read an 11th byte.
		testCase{name: "size-overflow-exact-10", data: []byte{0x90, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80}, offset: 12, hashSize: 20, limit: math.MaxInt64},
		testCase{name: "size-overflow-11", data: []byte{0x90, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}, offset: 12, hashSize: 20, limit: math.MaxInt64},
		// OFS delta edge errors: distance 0, distance == offset-11, distance overflow (both with and without trailing byte).
		testCase{name: "ofs-distance-zero", data: []byte{0x61, 0x00}, offset: 100, hashSize: 20, limit: 100},
		testCase{name: "ofs-distance-exceeds-offset-12", data: appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 1), 89), offset: 100, hashSize: 20, limit: 100},
		testCase{name: "ofs-distance-overflow-truncated", data: []byte{0x61, 0xff}, offset: 100, hashSize: 20, limit: 100},
		testCase{name: "ofs-distance-overflow-extra", data: []byte{0x61, 0xff, 0x01}, offset: 100, hashSize: 20, limit: 100},
		// REF delta truncations: 0 remaining (io.EOF) and partial hash (io.ErrUnexpectedEOF).
		testCase{name: "ref-sha1-eof", data: appendPackHeader(gitobj.REFDeltaObject, 10), offset: 12, hashSize: 20, limit: 100},
		testCase{name: "ref-sha1-partial-1", data: append(appendPackHeader(gitobj.REFDeltaObject, 10), 0xaa), offset: 12, hashSize: 20, limit: 100},
		testCase{name: "ref-sha1-partial-19", data: append(appendPackHeader(gitobj.REFDeltaObject, 10), sha1Hash[:19]...), offset: 12, hashSize: 20, limit: 100},
		testCase{name: "ref-sha256-eof", data: appendPackHeader(gitobj.REFDeltaObject, 10), offset: 12, hashSize: 32, limit: 100},
		testCase{name: "ref-sha256-partial-31", data: append(appendPackHeader(gitobj.REFDeltaObject, 10), sha256Hash[:31]...), offset: 12, hashSize: 32, limit: 100},
	)

	// Truncate valid OFS, REF, and multi-byte blob headers at every prefix length.
	for _, sample := range []struct {
		name     string
		data     []byte
		offset   int64
		hashSize int
	}{
		{"trunc-blob", appendPackHeader(gitobj.BlobObject, 1<<20+7), 12, 20},
		{"trunc-ofs", appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 500), 16512), 100000, 20},
		{"trunc-ref-sha1", append(appendPackHeader(gitobj.REFDeltaObject, 500), sha1Hash...), 12, 20},
		{"trunc-ref-sha256", append(appendPackHeader(gitobj.REFDeltaObject, 500), sha256Hash...), 12, 32},
	} {
		for cut := range len(sample.data) {
			cases = append(cases, testCase{
				name:     sample.name,
				data:     sample.data[:cut],
				offset:   sample.offset,
				hashSize: sample.hashSize,
				limit:    1 << 24,
			})
		}
	}

	for _, tc := range cases {
		r := bytes.NewReader(tc.data)
		wantH, wantErr := ReadHeader(r, tc.offset, tc.hashSize, tc.limit)
		wantConsumed := len(tc.data) - r.Len()

		gotH, gotConsumed, gotErr := ReadHeaderBytes(tc.data, tc.offset, tc.hashSize, tc.limit)
		if wantErr != nil {
			require.Error(t, gotErr, tc.name)
			require.Equal(t, wantErr.Error(), gotErr.Error(), tc.name)
			require.Equal(t, errors.Is(wantErr, ErrLimit), errors.Is(gotErr, ErrLimit), tc.name)
			require.Equal(t, errors.Is(wantErr, io.EOF), errors.Is(gotErr, io.EOF), tc.name)
			require.Equal(t, errors.Is(wantErr, io.ErrUnexpectedEOF), errors.Is(gotErr, io.ErrUnexpectedEOF), tc.name)
			require.Zero(t, gotConsumed, tc.name)
		} else {
			require.NoError(t, gotErr, tc.name)
			require.Equal(t, wantH, gotH, tc.name)
			require.Equal(t, wantConsumed, gotConsumed, tc.name)
		}
	}
}

func TestReadHeaderBytesZeroAllocs(t *testing.T) {
	blobHdr := append(appendPackHeader(gitobj.BlobObject, 4096), 0x78, 0x9c)
	ofsHdr := append(appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 512), 16512), 0x78, 0x9c)
	ref1Hdr := append(append(appendPackHeader(gitobj.REFDeltaObject, 512), bytes.Repeat([]byte{0x11}, 20)...), 0x78, 0x9c)
	ref256Hdr := append(append(appendPackHeader(gitobj.REFDeltaObject, 512), bytes.Repeat([]byte{0x22}, 32)...), 0x78, 0x9c)

	for _, tc := range []struct {
		name     string
		data     []byte
		offset   int64
		hashSize int
	}{
		{"blob", blobHdr, 12, 20},
		{"ofs", ofsHdr, 100000, 20},
		{"ref-sha1", ref1Hdr, 12, 20},
		{"ref-sha256", ref256Hdr, 12, 32},
	} {
		allocs := testing.AllocsPerRun(100, func() {
			_, _, err := ReadHeaderBytes(tc.data, tc.offset, tc.hashSize, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
		})
		require.Zero(t, allocs, "%s should not allocate", tc.name)
	}
}

func TestDeltaChainMidSizedBorrowedRanges(t *testing.T) {
	// Blobs below 64 KiB materialize immediately; blobs >= 64 KiB borrow pieces
	// across intermediate links until a checkpoint materializes.
	below := strings.Repeat("a", 64<<10-1)
	prog := binary.AppendUvarint(nil, uint64(len(below)))
	prog = binary.AppendUvarint(prog, uint64(len(below)+1))
	prog = appendTestCopy(prog, 0, len(below))
	prog = append(prog, 1, '!')
	var small DeltaChain
	small.Reset(below)
	require.NoError(t, small.Apply(t.Context(), string(prog), 1<<20, false))
	got, ready := small.Text()
	require.True(t, ready, "blobs under 64 KiB should materialize")
	require.Equal(t, below+"!", got)

	for _, initialSize := range []int{64 << 10, 128 << 10, 256 << 10} {
		random := rand.New(rand.NewPCG(uint64(initialSize), 99))
		want := strings.Repeat("0123456789abcdef", initialSize/16)
		var chain DeltaChain
		chain.Reset(want)
		for i := range 24 {
			pivot := 1 + random.IntN(len(want)-1)
			literal := []byte{byte(i), 'M', byte(i >> 1)}
			delta := binary.AppendUvarint(nil, uint64(len(want)))
			delta = binary.AppendUvarint(delta, uint64(len(want)+len(literal)))
			delta = appendTestCopy(delta, pivot, len(want)-pivot)
			delta = append(delta, byte(len(literal)))
			delta = append(delta, literal...)
			delta = appendTestCopy(delta, 0, pivot)
			want = want[pivot:] + string(literal) + want[:pivot]
			checkpoint := i%6 == 5
			require.NoError(t, chain.Apply(t.Context(), string(delta), 1<<20, checkpoint))
			text, isReady := chain.Text()
			require.Equal(t, checkpoint, isReady)
			if isReady {
				require.Equal(t, want, text)
			}
		}
	}
}

func TestDeltaChainSniffPrefix(t *testing.T) {
	base := strings.Repeat("header-text-", 6000) // 72 KiB (triggers borrowed ranges)
	var chain DeltaChain
	chain.Reset(base)

	// Intermediate non-materialized link prepending a literal.
	midLit := "INTERMEDIATE-"
	delta1 := binary.AppendUvarint(nil, uint64(len(base)))
	delta1 = binary.AppendUvarint(delta1, uint64(len(base)+len(midLit)))
	delta1 = append(delta1, byte(len(midLit)))
	delta1 = append(delta1, midLit...)
	delta1 = appendTestCopy(delta1, 0, len(base))
	require.NoError(t, chain.Apply(t.Context(), string(delta1), 1<<20, false))
	_, ready := chain.Text()
	require.False(t, ready)

	// Final delta injecting a NUL byte near the start of the target.
	finalLit := "ELF\x00binary"
	delta2 := binary.AppendUvarint(nil, uint64(chain.Size()))
	delta2 = binary.AppendUvarint(delta2, uint64(chain.Size()+len(finalLit)))
	delta2 = append(delta2, byte(len(finalLit)))
	delta2 = append(delta2, finalLit...)
	delta2 = appendTestCopy(delta2, 0, chain.Size())

	var sniff [32]byte
	targetSize, n, err := chain.SniffPrefix(t.Context(), string(delta2), 1<<20, sniff[:])
	require.NoError(t, err)
	require.Equal(t, chain.Size()+len(finalLit), targetSize)
	require.Equal(t, 32, n)
	require.Equal(t, (finalLit + midLit + base)[:32], string(sniff[:n]))

	// Verify SniffPrefix matches full Apply output exactly.
	require.NoError(t, chain.Apply(t.Context(), string(delta2), 1<<20, true))
	full, ready := chain.Text()
	require.True(t, ready)
	require.Equal(t, full[:32], string(sniff[:n]))
}

func TestApplyDeltaSinglePassAndPrevalidateValidation(t *testing.T) {
	// Exercise exact boundary at 256 KiB (single-pass) and 256 KiB + 1 (pre-validated).
	for _, targetSize := range []int{0, 64, 16 << 10, 256 << 10, 256<<10 + 1} {
		base := strings.Repeat("abcdefgh", max(1, (targetSize+7)/8))[:max(1, targetSize)]
		if targetSize == 0 {
			base = ""
		}

		// Valid delta copying base in chunks plus literal tail when nonempty.
		valid := binary.AppendUvarint(nil, uint64(len(base)))
		valid = binary.AppendUvarint(valid, uint64(targetSize))
		if targetSize > 0 {
			copyLen := targetSize - 1
			for off := 0; off < copyLen; {
				step := min(copyLen-off, 65536)
				if step == 65536 {
					// Test implicit 65536 copy size (size bits all zero).
					valid = append(valid, 0x8f)
					valid = binary.LittleEndian.AppendUint32(valid, uint32(off))
				} else {
					valid = appendTestCopy(valid, off, step)
				}
				off += step
			}
			valid = append(valid, 1, 'Z')
		}
		got, err := ApplyDelta(t.Context(), base, string(valid), int64(targetSize))
		require.NoError(t, err)
		if targetSize == 0 {
			require.Empty(t, got)
		} else {
			require.Equal(t, base[:targetSize-1]+"Z", got)
		}

		// Truncated copy instruction.
		truncCopy := binary.AppendUvarint(nil, uint64(len(base)))
		truncCopy = binary.AppendUvarint(truncCopy, uint64(max(1, targetSize)))
		truncCopy = append(truncCopy, 0x91, 0x00) // expects 2 bytes, only 1 provided
		got, err = ApplyDelta(t.Context(), base, string(truncCopy), int64(max(1, targetSize)))
		require.ErrorContains(t, err, "truncated Git delta copy")
		require.Empty(t, got)

		// Copy out of bounds.
		oobCopy := binary.AppendUvarint(nil, uint64(len(base)))
		oobCopy = binary.AppendUvarint(oobCopy, uint64(max(1, targetSize)))
		oobCopy = appendTestCopy(oobCopy, len(base), 1)
		got, err = ApplyDelta(t.Context(), base, string(oobCopy), int64(max(1, targetSize)))
		require.ErrorContains(t, err, "git delta copy out of bounds")
		require.Empty(t, got)

		// Invalid literal opcode 0.
		badLit := binary.AppendUvarint(nil, uint64(len(base)))
		badLit = binary.AppendUvarint(badLit, uint64(max(1, targetSize)))
		badLit = append(badLit, 0x00)
		got, err = ApplyDelta(t.Context(), base, string(badLit), int64(max(1, targetSize)))
		require.ErrorContains(t, err, "invalid Git delta literal")
		require.Empty(t, got)

		// Result size mismatch (short output).
		shortOut := binary.AppendUvarint(nil, uint64(len(base)))
		shortOut = binary.AppendUvarint(shortOut, uint64(max(1, targetSize)))
		got, err = ApplyDelta(t.Context(), base, string(shortOut), int64(max(1, targetSize)))
		require.ErrorContains(t, err, "git delta result size mismatch")
		require.Empty(t, got)
	}
}

func BenchmarkReadHeader(b *testing.B) {
	hdr := append(appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 4096), 16512), 0x78, 0x9c)
	b.Run("ReadHeader", func(b *testing.B) {
		var r bytes.Reader
		b.ReportAllocs()
		for b.Loop() {
			r.Reset(hdr)
			if _, err := ReadHeader(&r, 100000, 20, 1<<20); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadHeaderBytes", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := ReadHeaderBytes(hdr, 100000, 20, 1<<20); err != nil {
				b.Fatal(err)
			}
		}
	})
}
