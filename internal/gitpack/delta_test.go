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
	// Three checks precede copying; the fourth fires after the first 256 KiB chunk.
	counted := &cancelCopyContext{Context: ctx, cancel: cancel, checks: 4}
	got, err := ApplyDelta(counted, base, string(delta), int64(len(base)))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, got)
}

func TestDeltaChainAcrossBorrowedRanges(t *testing.T) {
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

	// Rotate binary data and insert fresh literals. Later copies cross the
	// boundaries of older edits and can move backwards in their source.
	for _, initialSize := range []int{64 << 10, 384 << 10} {
		random := rand.New(rand.NewPCG(21, uint64(initialSize)))
		want := strings.Repeat("π\x00\xff\t\r\n", initialSize/7+1)[:initialSize]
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

	// Cancel a checkpoint in the middle of copying borrowed bytes. Three checks
	// precede copying; the fourth fires after the first 256 KiB chunk (midway
	// through the third piece). The next delta still names the previous version
	// as its base.
	checkpoint := binary.AppendUvarint(nil, uint64(len(rotated)))
	checkpoint = binary.AppendUvarint(checkpoint, uint64(len(rotated)+1))
	checkpoint = appendTestCopy(checkpoint, 0, len(rotated))
	checkpoint = append(checkpoint, 1, '!')
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	counted := &cancelCopyContext{Context: ctx, cancel: cancel, checks: 4}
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

	cases := []testCase{
		// REF deltas (SHA-1 and SHA-256, with and without trailing bytes).
		{"ref-sha1", append(append(appendPackHeader(gitobj.REFDeltaObject, 123), sha1Hash...), trailing...), 12, 20, 1 << 20},
		{"ref-sha256", append(append(appendPackHeader(gitobj.REFDeltaObject, 9999), sha256Hash...), trailing...), 12, 32, 1 << 20},
		{"ref-sha1-exact", append(appendPackHeader(gitobj.REFDeltaObject, 5), sha1Hash...), 12, 20, 1 << 20},
		{"ref-sha256-exact", append(appendPackHeader(gitobj.REFDeltaObject, 5), sha256Hash...), 12, 32, 1 << 20},
		// Parameter validation boundaries.
		{"offset-too-small", []byte{0x10}, 11, 20, 100},
		{"bad-hash-size", []byte{0x10}, 12, 16, 100},
		{"negative-limit", []byte{0x10}, 12, 20, -1},
		// Nil input, invalid types, limits, and size/OFS overflows.
		{"nil-data", nil, 12, 20, 100},
		{"invalid-type-0", []byte{0x00}, 12, 20, 100},
		{"type-5", []byte{0x50}, 12, 20, 100},
		{"limit-zero-size-zero", []byte{0x10}, 12, 20, 0},
		{"limit-zero-size-one", []byte{0x11}, 12, 20, 0},
		{"limit-zero-redundant-zero", []byte{0x90, 0x00}, 12, 20, 0},
		{"limit-zero-continuation-nonzero", []byte{0x90, 0x01}, 12, 20, 0},
		{"limit-exact", appendPackHeader(gitobj.BlobObject, 1024), 12, 20, 1024},
		{"limit-exceeded-post-loop", appendPackHeader(gitobj.BlobObject, 1025), 12, 20, 1024},
		{"limit-exceeded-in-loop", appendPackHeader(gitobj.BlobObject, 1<<20), 12, 20, 1024},
		{"limit-maxint64", appendPackHeader(gitobj.BlobObject, 1<<30), 12, 20, math.MaxInt64},
		{"size-overflow", []byte{0x90, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80}, 12, 20, math.MaxInt64},
		{"ofs-distance-zero", []byte{0x61, 0x00}, 100, 20, 100},
		{"ofs-distance-exceeds-offset-12", appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 1), 89), 100, 20, 100},
		{"ofs-distance-overflow", []byte{0x61, 0xff}, 100, 20, 100},
	}

	for _, kind := range []gitobj.ObjectType{gitobj.CommitObject, gitobj.TreeObject, gitobj.BlobObject, gitobj.TagObject} {
		for _, size := range []uint64{0, 1, 15, 16, 127, 128, 16384, 1<<20 + 7} {
			cases = append(cases, testCase{kind.String(), append(appendPackHeader(kind, size), trailing...), 12, 20, 1 << 24})
		}
	}

	for _, tc := range []struct {
		offset int64
		dist   uint64
	}{
		{13, 1}, {100, 88}, {1000, 127}, {1000, 128}, {100000, 16512}, {1 << 40, 1<<30 + 12345},
	} {
		hdr := append(appendOFSDistance(appendPackHeader(gitobj.OFSDeltaObject, 42), tc.dist), trailing...)
		cases = append(cases, testCase{"ofs-valid", hdr, tc.offset, 20, 1 << 20})
	}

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
			cases = append(cases, testCase{sample.name, sample.data[:cut], sample.offset, sample.hashSize, 1 << 24})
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
			require.Zero(t, wantH, tc.name)
			require.Zero(t, gotH, tc.name)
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

	// Sniff against the materialized base before applying delta1.
	var sniff [32]byte
	targetSize, n, err := chain.SniffPrefix(t.Context(), string(delta1), 1<<20, sniff[:])
	require.NoError(t, err)
	require.Equal(t, len(base)+len(midLit), targetSize)
	require.Equal(t, 32, n)
	require.Equal(t, (midLit + base)[:32], string(sniff[:n]))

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

	targetSize, n, err = chain.SniffPrefix(t.Context(), string(delta2), 1<<20, sniff[:])
	require.NoError(t, err)
	require.Equal(t, chain.Size()+len(finalLit), targetSize)
	require.Equal(t, 32, n)
	require.Equal(t, (finalLit + midLit + base)[:32], string(sniff[:n]))

	// Verify SniffPrefix matches full Apply output exactly.
	require.NoError(t, chain.Apply(t.Context(), string(delta2), 1<<20, true))
	full, ready := chain.Text()
	require.True(t, ready)
	require.Equal(t, full[:32], string(sniff[:n]))

	// Corrupt zero-target delta with trailing opcode must fail and return zeros.
	corruptZero := append(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(chain.Size())), 0), 0x00)
	targetSize, n, err = chain.SniffPrefix(t.Context(), string(corruptZero), 1<<20, sniff[:])
	require.Error(t, err)
	require.Zero(t, targetSize)
	require.Zero(t, n)

	// Empty dst still checks ctx.Err() and returns zeros on error.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	targetSize, n, err = chain.SniffPrefix(ctx, string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(chain.Size())), 1)), 1<<20, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, targetSize)
	require.Zero(t, n)
}

func TestDeltaChainTargetSize(t *testing.T) {
	var chain DeltaChain
	chain.Reset("hello world") // 11 bytes

	valid := binary.AppendUvarint(binary.AppendUvarint(nil, 11), 4<<20)
	got, err := chain.TargetSize(string(valid), 8<<20)
	require.NoError(t, err)
	require.Equal(t, 4<<20, got)

	_, err = chain.TargetSize(string(valid), 1<<20)
	require.ErrorIs(t, err, ErrLimit)

	wrongBase := binary.AppendUvarint(binary.AppendUvarint(nil, 12), 16)
	_, err = chain.TargetSize(string(wrongBase), 1<<20)
	require.ErrorContains(t, err, "base size mismatch")

	_, err = chain.TargetSize("\x80", 1<<20)
	require.ErrorContains(t, err, "invalid Git delta size")
}

func TestApplyDeltaSinglePassAndPrevalidateValidation(t *testing.T) {
	// Exercise exact boundary at 256 KiB (single-pass) and 256 KiB + 1 (pre-validated).
	for _, targetSize := range []int{0, 64, 16 << 10, 256 << 10, 256<<10 + 1} {
		base := strings.Repeat("abcdefgh", (targetSize+7)/8)[:targetSize]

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

		errTarget := max(1, targetSize)
		errHeader := binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(base))), uint64(errTarget))
		for _, tc := range []struct {
			ops     []byte
			wantErr string
		}{
			{[]byte{0x91, 0x00}, "truncated Git delta copy"},
			{appendTestCopy(nil, len(base), 1), "git delta copy out of bounds"},
			{[]byte{0x00}, "invalid Git delta literal"},
			{nil, "git delta result size mismatch"},
		} {
			got, err := ApplyDelta(t.Context(), base, string(errHeader)+string(tc.ops), int64(errTarget))
			require.ErrorContains(t, err, tc.wantErr)
			require.Empty(t, got)
		}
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
