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
			gotEnc, gotBOM := Detect(raw)
			require.Equal(t, tc.enc, gotEnc)
			require.Equal(t, tc.wantBOM, gotBOM)

			gotStrEnc, gotStrBOM := DetectString(string(raw))
			require.Equal(t, tc.enc, gotStrEnc)
			require.Equal(t, tc.wantBOM, gotStrBOM)

			decoded, err := DecodeString(t.Context(), string(raw), gotEnc, gotBOM)
			require.NoError(t, err)
			require.Equal(t, tc.text, decoded)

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
	}{
		{"empty", nil},
		{"single_byte", []byte("a")},
		{"plain_utf8", []byte("$token = \"xoxb-123456\"\n")},
		{"utf8_with_bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte("hello world\n")...)},
		{"utf32le_bom", []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0, 'b', 0, 0, 0}},
		{"utf32be_bom", []byte{0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, 'a', 0, 0, 0, 'b'}},
		{"all_zeros", make([]byte, 256)},
		{"elf_header", append([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"), bytes.Repeat([]byte("A"), 64)...)},
		{"pe_header", append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00"), bytes.Repeat([]byte{0}, 64)...)},
		{"zip_header", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00")},
		{"png_header", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")},
		{"tiny_binary_fixture", []byte("\x00TOKEN_BINARY")},
		{"short_nobom_under_min", []byte{'a', 0, 'b', 0, 'c', 0}},
		{"bom_with_nul_unit", []byte{0xFF, 0xFE, 'a', 0, 0, 0, 'b', 0}},
		{"bom_with_unpaired_high_surrogate", []byte{0xFF, 0xFE, 0x00, 0xD8, 'a', 0}},
		{"bom_with_unpaired_low_surrogate", []byte{0xFF, 0xFE, 0x00, 0xDC, 'a', 0}},
		{"bom_with_c0_control", []byte{0xFF, 0xFE, 'a', 0, 0x01, 0x00, 'b', 0}},
		{"random_binary_with_le_bom", randomWithLEBOM},
		{"random_binary_with_be_bom", randomWithBEBOM},
		{"pcm_like_uint16", pcmLike},
		{"nul_separated_even", []byte(strings.Repeat("API_KEY=0123456789abcde\x00", 20))},
		{"nul_separated_odd", []byte(strings.Repeat("API_KEY=0123456789abcdef\x00", 20))},
		{"nul_separated_short", []byte(strings.Repeat("a=1\x00", 200))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, bom := Detect(tc.data)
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
	enc, bom := Detect(prefix)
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
		0x9F, // trailing odd byte -> U+FFFD
	}
	want := "\uFFFDA\uFFFD🔑\uFFFD"
	decoded, err := DecodeString(t.Context(), string(raw), LittleEndian, 0)
	require.NoError(t, err)
	require.Equal(t, want, decoded)

	got, err := io.ReadAll(NewReader(iotest.OneByteReader(bytes.NewReader(raw)), LittleEndian))
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

func TestDecodeStringCancellation(t *testing.T) {
	raw := string(encodeUTF16(strings.Repeat("line of text\n", 10000), LittleEndian, true))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := DecodeString(ctx, raw, LittleEndian, 2)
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

	t.Run("split_first_reads", func(t *testing.T) {
		for _, bom := range []bool{true, false} {
			raw := encodeUTF16(text, LittleEndian, bom)
			got, err := io.ReadAll(NewAutoReader(iotest.OneByteReader(bytes.NewReader(raw))))
			require.NoError(t, err)
			require.Equal(t, text, string(got))
		}
	})

	t.Run("short_and_empty_input", func(t *testing.T) {
		for _, in := range []string{"", "a", "short"} {
			got, err := io.ReadAll(NewAutoReader(strings.NewReader(in)))
			require.NoError(t, err)
			require.Equal(t, in, string(got))
		}
	})

	t.Run("preserves_error", func(t *testing.T) {
		boom := errors.New("read failed")
		got, err := io.ReadAll(NewAutoReader(io.MultiReader(strings.NewReader("abc"), errReader{err: boom})))
		require.ErrorIs(t, err, boom)
		require.Equal(t, "abc", string(got))
	})

	t.Run("does_not_block_pipe", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()

		ar := NewAutoReader(pr)
		go func() {
			_, _ = pw.Write([]byte("one line\n"))
		}()
		buf := make([]byte, 32)
		n, err := ar.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "one line\n", string(buf[:n]))
	})
}

func TestDetectToleratesImperfectText(t *testing.T) {
	const line = "$token = \"secret-value\"\r\n"
	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		unit := func(u uint16) []byte {
			if enc == LittleEndian {
				return binary.LittleEndian.AppendUint16(nil, u)
			}
			return binary.BigEndian.AppendUint16(nil, u)
		}
		for name, raw := range map[string][]byte{
			"backspace":           append(encodeUTF16(line, enc, true), unit('\b')...),
			"nul":                 append(encodeUTF16(line, enc, true), unit(0)...),
			"unpaired_surrogate":  append(append(encodeUTF16(line, enc, true), unit(0xD800)...), unit('a')...),
			"trailing_byte":       append(encodeUTF16(line, enc, true), '\n'),
			"trailing_byte_nobom": append(encodeUTF16(line, enc, false), '\n'),
		} {
			got, bom := Detect(raw)
			require.Equal(t, enc, got, name)
			decoded, err := DecodeString(t.Context(), string(raw), got, bom)
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(decoded, line), name)
			if strings.HasPrefix(name, "trailing_byte") {
				require.Equal(t, line+"\n", decoded, name)
			}
		}
	}
}

func TestDecodeMixedEncodings(t *testing.T) {
	const (
		ascii = "API_KEY=0123456789abcdef\n" // odd length
		wide  = "$token = \"secret-value\" # 日本\r\n"
		// ASCII only: after single-byte text, UTF-16 without a BOM fits either
		// byte order, which matters only to other characters.
		appended = "$token = \"secret-value\"\r\n"
	)
	long := strings.Repeat("padding line\r\n", 3000)
	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		for _, tc := range []struct {
			name string
			raw  []byte
			want []string
		}{
			{"even_ascii_appended", append(encodeUTF16(wide, enc, true), ascii+" "...), []string{wide, ascii}},
			{"odd_ascii_appended", append(encodeUTF16(wide, enc, true), ascii...), []string{wide, ascii}},
			{"ascii_appended_past_sniff_window", append(encodeUTF16(wide+long, enc, true), ascii...), []string{wide + long, ascii}},
			{"ascii_in_the_middle", append(append(encodeUTF16(wide, enc, true), ascii...), encodeUTF16("later = 1\n", enc, false)...), []string{wide, ascii, "later = 1\n"}},
			{"long_ascii_appended", append(encodeUTF16(wide, enc, true), long+ascii...), []string{wide, long + ascii}},
			{"short_utf16_appended_to_long_even_ascii", append([]byte(strings.Repeat(ascii, 100)), encodeUTF16(appended, enc, false)...), []string{strings.Repeat(ascii, 100) + appended}},
			{"short_utf16_appended_to_long_odd_ascii", append([]byte(strings.Repeat(ascii, 101)), encodeUTF16(appended, enc, false)...), []string{strings.Repeat(ascii, 101) + appended}},
			{"utf16_appended_to_even_ascii", append([]byte(ascii+" "), encodeUTF16(strings.Repeat("x = 1\n", 9), enc, false)...), []string{ascii, strings.Repeat("x = 1\n", 9)}},
			{"utf16_appended_to_odd_ascii", append([]byte(ascii), encodeUTF16(strings.Repeat("x = 1\n", 9), enc, false)...), []string{ascii, strings.Repeat("x = 1\n", 9)}},
		} {
			got, bom := Detect(tc.raw)
			require.NotEqual(t, None, got, tc.name)
			decoded, err := DecodeString(t.Context(), string(tc.raw), got, bom)
			require.NoError(t, err)
			for _, want := range tc.want {
				require.Contains(t, decoded, want, tc.name)
			}
			streamed, err := io.ReadAll(NewReader(iotest.OneByteReader(bytes.NewReader(tc.raw[bom:])), got))
			require.NoError(t, err)
			require.Equal(t, decoded, string(streamed), tc.name)
		}
	}

	// Both bytes of these characters are ASCII. They must not be read as
	// single-byte text, nor shift the text after them.
	for _, text := range []string{
		strings.Repeat("あなたのための", 20) + wide,
		strings.Repeat("本", 7) + "言" + wide,
	} {
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			decoded, err := DecodeString(t.Context(), string(encodeUTF16(text, enc, false)), enc, 0)
			require.NoError(t, err)
			require.Equal(t, text, decoded)
		}
	}
	misread := strings.Repeat("本", 20) + "漢" + wide
	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		decoded, err := DecodeString(t.Context(), string(encodeUTF16(misread, enc, false)), enc, 0)
		require.NoError(t, err)
		require.True(t, strings.HasSuffix(decoded, wide), decoded)
	}
}

func FuzzDecodeAndReader(f *testing.F) {
	f.Add(encodeUTF16("hello 🔑 world\r\n", LittleEndian, true), false)
	f.Add(encodeUTF16("hello 🔑 world\r\n", BigEndian, false), true)
	f.Add([]byte{0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00, 0x42}, false)
	f.Add([]byte{0x00, 0x00, 0xFE, 0xFF, 0x00}, true)
	f.Add(append(encodeUTF16("wide\n", LittleEndian, true), "single-byte text, then\nw\x00i\x00d\x00e\x00"...), false)
	f.Fuzz(func(t *testing.T, data []byte, bigEndian bool) {
		Detect(data)
		enc := LittleEndian
		if bigEndian {
			enc = BigEndian
		}
		str, err := DecodeString(t.Context(), string(data), enc, 0)
		require.NoError(t, err)
		require.True(t, utf8.ValidString(str))

		streamed, err := io.ReadAll(NewReader(bytes.NewReader(data), enc))
		require.NoError(t, err)
		require.Equal(t, str, string(streamed))

		if len(data) <= 256 {
			small := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(data)), enc), 2)
			require.Equal(t, str, string(small))
		}
	})
}
