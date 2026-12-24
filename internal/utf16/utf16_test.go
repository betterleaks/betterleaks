package utf16

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
	stdutf16 "unicode/utf16"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func encodeUTF16(s string, enc Encoding, bom bool) []byte {
	var out []byte
	if bom {
		if enc == LittleEndian {
			out = append(out, 0xFF, 0xFE)
		} else {
			out = append(out, 0xFE, 0xFF)
		}
	}
	for _, u := range stdutf16.Encode([]rune(s)) {
		if enc == LittleEndian {
			out = binary.LittleEndian.AppendUint16(out, u)
		} else {
			out = binary.BigEndian.AppendUint16(out, u)
		}
	}
	return out
}

func TestDetectAndDecode(t *testing.T) {
	const samplePS1 = "$token = \"xoxb-114710497465-0752917034236-z63FfkCzJr4i0B3JrTAwR4y9\"\r\n"
	const mixedText = "# 日本語コメント 🔑\r\n$token = \"xoxb-114710497465-0752917034236-z63FfkCzJr4i0B3JrTAwR4y9\"\r\n"
	const cjkOnly = "日本語だけのテキスト🚀秘密鍵"

	for _, tc := range []struct {
		name    string
		text    string
		enc     Encoding
		bom     bool
		wantBOM int
	}{
		{"utf16le_bom_ascii", samplePS1, LittleEndian, true, 2},
		{"utf16le_nobom_ascii", samplePS1, LittleEndian, false, 0},
		{"utf16be_bom_ascii", samplePS1, BigEndian, true, 2},
		{"utf16be_nobom_ascii", samplePS1, BigEndian, false, 0},
		{"utf16le_bom_mixed", mixedText, LittleEndian, true, 2},
		{"utf16le_nobom_mixed", mixedText, LittleEndian, false, 0},
		{"utf16be_bom_mixed", mixedText, BigEndian, true, 2},
		{"utf16be_nobom_mixed", mixedText, BigEndian, false, 0},
		{"utf16le_bom_cjk_no_nul", cjkOnly, LittleEndian, true, 2},
		{"utf16be_bom_cjk_no_nul", cjkOnly, BigEndian, true, 2},
		{"utf16le_bom_empty", "", LittleEndian, true, 2},
		{"utf16be_bom_empty", "", BigEndian, true, 2},
		{"utf16le_bom_short", "a", LittleEndian, true, 2},
		{"utf16le_nobom_min", "a=1\n", LittleEndian, false, 0},
		{"utf16be_nobom_min", "a=1\n", BigEndian, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := encodeUTF16(tc.text, tc.enc, tc.bom)
			gotEnc, gotBOM := Detect(raw, true)
			require.Equal(t, tc.enc, gotEnc)
			require.Equal(t, tc.wantBOM, gotBOM)

			gotStrEnc, gotStrBOM := DetectString(string(raw), true)
			require.Equal(t, tc.enc, gotStrEnc)
			require.Equal(t, tc.wantBOM, gotStrBOM)

			require.Equal(t, tc.text, DecodeString(string(raw), gotEnc, gotBOM))

			// Streaming reader with both full reads and 1-byte reads/writes.
			all, err := io.ReadAll(NewReader(bytes.NewReader(raw[gotBOM:]), gotEnc))
			require.NoError(t, err)
			require.Equal(t, tc.text, string(all))

			oneByteOut := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(raw[gotBOM:])), gotEnc), 1)
			require.Equal(t, tc.text, string(oneByteOut))

			threeByteOut := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(raw[gotBOM:])), gotEnc), 3)
			require.Equal(t, tc.text, string(threeByteOut))
		})
	}
}

func readSmallChunks(t *testing.T, r io.Reader, step int) []byte {
	t.Helper()
	var out []byte
	buf := make([]byte, step)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out
		}
		require.NoError(t, err)
	}
}

func TestDetectRejectsNonUTF16(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	randomWithLEBOM := make([]byte, 512)
	randomWithLEBOM[0], randomWithLEBOM[1] = 0xFF, 0xFE
	for i := 2; i < len(randomWithLEBOM); i++ {
		randomWithLEBOM[i] = byte(rng.IntN(256))
	}
	randomWithBEBOM := append([]byte{0xFE, 0xFF}, randomWithLEBOM[2:]...)

	// 16-bit little-endian integer array with small control-range values.
	pcmLike := make([]byte, 256)
	for i := 0; i < len(pcmLike); i += 2 {
		pcmLike[i] = byte((i/2)%31 + 1) // 0x01..0x1F (includes C0 controls)
		pcmLike[i+1] = 0x00
	}

	for _, tc := range []struct {
		name string
		data []byte
		eof  bool
	}{
		{"empty", nil, true},
		{"single_byte", []byte("a"), true},
		{"plain_utf8", []byte("$token = \"xoxb-123456\"\n"), true},
		{"utf8_with_bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte("hello world\n")...), true},
		{"utf32le_bom", []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0, 'b', 0, 0, 0}, true},
		{"utf32be_bom", []byte{0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, 'a', 0, 0, 0, 'b'}, true},
		{"all_zeros", make([]byte, 256), true},
		{"elf_header", append([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"), bytes.Repeat([]byte("A"), 64)...), true},
		{"pe_header", append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00"), bytes.Repeat([]byte{0}, 64)...), true},
		{"zip_header", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), true},
		{"png_header", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), true},
		{"tiny_binary_fixture", []byte("\x00TOKEN_BINARY"), true},
		{"short_nobom_under_min", []byte{'a', 0, 'b', 0, 'c', 0}, true},
		{"odd_length_with_bom", []byte{0xFF, 0xFE, 'a', 0, 'b'}, true},
		{"odd_length_nobom", []byte{'a', 0, 'b', 0, 'c', 0, 'd', 0, 'e'}, true},
		{"bom_with_nul_unit", []byte{0xFF, 0xFE, 'a', 0, 0, 0, 'b', 0}, true},
		{"bom_with_unpaired_high_surrogate", []byte{0xFF, 0xFE, 0x00, 0xD8, 'a', 0}, true},
		{"bom_with_unpaired_low_surrogate", []byte{0xFF, 0xFE, 0x00, 0xDC, 'a', 0}, true},
		{"bom_with_trailing_high_surrogate_at_eof", []byte{0xFF, 0xFE, 'a', 0, 0x00, 0xD8}, true},
		{"bom_with_c0_control", []byte{0xFF, 0xFE, 'a', 0, 0x01, 0x00, 'b', 0}, true},
		{"random_binary_with_le_bom", randomWithLEBOM, true},
		{"random_binary_with_be_bom", randomWithBEBOM, true},
		{"pcm_like_uint16", pcmLike, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, bom := Detect(tc.data, tc.eof)
			require.Equal(t, None, enc)
			require.Equal(t, 0, bom)
		})
	}
}

func TestDetectAllowsTruncatedSurrogateAtSniffBoundary(t *testing.T) {
	// A non-EOF sniff window ending right after a high surrogate must still be
	// recognized as UTF-16 so large files with an emoji straddling byte 8000 work.
	prefix := append(encodeUTF16(strings.Repeat("a", SniffBytes/2-2), LittleEndian, true), 0x3D, 0xD8)
	require.Len(t, prefix, SniffBytes)
	enc, bom := Detect(prefix, false)
	require.Equal(t, LittleEndian, enc)
	require.Equal(t, 2, bom)
}

func TestDecodeInvalidSurrogatesAndTruncatedOddByte(t *testing.T) {
	// Unpaired high surrogate followed by ASCII 'A', unpaired low surrogate, then trailing odd byte.
	raw := []byte{
		0x00, 0xD8, // unpaired high surrogate -> U+FFFD
		'A', 0x00, // 'A'
		0x00, 0xDC, // unpaired low surrogate -> U+FFFD
		0x3D, 0xD8, 0x11, 0xDD, // valid surrogate pair -> U+1F511 (🔑)
		'Z', // trailing odd byte -> U+FFFD
	}
	want := "\uFFFDA\uFFFD🔑\uFFFD"
	require.Equal(t, want, DecodeString(string(raw), LittleEndian, 0))

	got, err := io.ReadAll(NewReader(iotest.OneByteReader(bytes.NewReader(raw)), LittleEndian))
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

func TestDecodeStringContextCancellation(t *testing.T) {
	raw := string(encodeUTF16(strings.Repeat("line of text\n", 10000), LittleEndian, true))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := DecodeStringContext(ctx, raw, LittleEndian, 2)
	require.ErrorIs(t, err, context.Canceled)
}

func TestReaderPreservesUnderlyingError(t *testing.T) {
	boom := errors.New("read failed")
	prefix := encodeUTF16("hello\n", LittleEndian, false)
	r := NewReader(io.MultiReader(bytes.NewReader(prefix), errReader{err: boom}), LittleEndian)
	got, err := io.ReadAll(r)
	require.ErrorIs(t, err, boom)
	require.Equal(t, "hello\n", string(got))
}

func TestAutoReader(t *testing.T) {
	const text = "$token = \"secret-value\"\r\n"

	t.Run("utf16le", func(t *testing.T) {
		raw := encodeUTF16(text, LittleEndian, true)
		got, err := io.ReadAll(NewAutoReader(bytes.NewReader(raw)))
		require.NoError(t, err)
		require.Equal(t, text, string(got))
	})

	t.Run("utf8_passthrough", func(t *testing.T) {
		got, err := io.ReadAll(NewAutoReader(strings.NewReader(text)))
		require.NoError(t, err)
		require.Equal(t, text, string(got))
	})

	t.Run("binary_passthrough", func(t *testing.T) {
		bin := []byte{0x00, 0x01, 0x02, 0x00, 0xFF}
		got, err := io.ReadAll(NewAutoReader(bytes.NewReader(bin)))
		require.NoError(t, err)
		require.Equal(t, bin, got)
	})

	t.Run("does_not_block_pipe", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()

		ar := NewAutoReader(pr)
		go func() {
			_, _ = pw.Write([]byte("short"))
		}()
		buf := make([]byte, 32)
		n, err := ar.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "short", string(buf[:n]))
	})
}

func FuzzDecodeAndReader(f *testing.F) {
	f.Add(encodeUTF16("hello 🔑 world\r\n", LittleEndian, true))
	f.Add(encodeUTF16("hello 🔑 world\r\n", BigEndian, false))
	f.Add([]byte{0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00, 0x42})
	f.Add([]byte{0x00, 0x00, 0xFE, 0xFF, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		enc, bom := Detect(data, true)
		if enc == None {
			return
		}
		str := DecodeString(string(data), enc, bom)
		require.True(t, utf8.ValidString(str))

		streamed, err := io.ReadAll(NewReader(bytes.NewReader(data[bom:]), enc))
		require.NoError(t, err)
		require.Equal(t, str, string(streamed))

		if len(data) <= 256 {
			small := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(data[bom:])), enc), 2)
			require.Equal(t, str, string(small))
		}
	})
}
