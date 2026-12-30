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
	const chineseOnly = "中文配置说明：包含大本水火和木用白空的测试文件"
	const leadingCJK = "日本語\r\n$token = \"secret-value\"\r\n"
	const leadingLowZero = "一二三\r\n$token = \"secret-value\"\r\n" // '一' is U+4E00 (0x00, 0x4E in LE)
	const bannerText = "──────────\r\n$token = \"secret-value\"\r\n"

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
		{"utf16le_bom_chinese_no_kana", chineseOnly, LittleEndian, true, 2},
		{"utf16be_bom_chinese_no_kana", chineseOnly, BigEndian, true, 2},
		{"utf16le_nobom_leading_cjk", leadingCJK, LittleEndian, false, 0},
		{"utf16be_nobom_leading_cjk", leadingCJK, BigEndian, false, 0},
		{"utf16le_nobom_leading_lowzero", leadingLowZero, LittleEndian, false, 0},
		{"utf16le_bom_box_banner", bannerText, LittleEndian, true, 2},
		{"utf16be_bom_box_banner", bannerText, BigEndian, true, 2},
		{"utf16le_nobom_box_banner", bannerText, LittleEndian, false, 0},
		{"utf16le_bom_empty", "", LittleEndian, true, 2},
		{"utf16be_bom_empty", "", BigEndian, true, 2},
		{"utf16le_bom_short", "a", LittleEndian, true, 2},
		{"utf16le_nobom_min", "a=1\n", LittleEndian, false, 0},
		{"utf16be_nobom_min", "a=1\n", BigEndian, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := encodeUTF16(tc.text, tc.enc, tc.bom)
			m := Detect(raw)
			require.Equal(t, tc.enc, m.Encoding)
			require.Equal(t, 0, m.Offset)
			require.Equal(t, tc.wantBOM, m.BOMLen)

			ms := DetectString(string(raw))
			require.Equal(t, m, ms)

			decoded, err := DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.Equal(t, tc.text, decoded)

			// Streaming reader with full, 1-byte, 3-byte, and 5-byte chunks.
			all, err := io.ReadAll(NewReader(bytes.NewReader(raw[m.BOMLen:]), m.Encoding))
			require.NoError(t, err)
			require.Equal(t, tc.text, string(all))

			for _, step := range []int{1, 3, 5} {
				got := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(raw[m.BOMLen:])), m.Encoding), step)
				require.Equal(t, tc.text, string(got), "step=%d", step)
			}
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

	// PDF with an embedded UTF-16BE metadata title inside an ASCII document.
	pdfWithTitle := append(
		[]byte("%PDF-1.4\n1 0 obj\n<< /Title (\xFE\xFF\x00T\x00i\x00t\x00l\x00e) >>\nendobj\n"),
		bytes.Repeat([]byte("2 0 obj\n<< /Type /Page /Contents 3 0 R >>\nendobj\n"), 200)...,
	)
	pdfWithJapaneseTitle := append(
		append([]byte("%PDF-1.4\n1 0 obj\n<< /Title ("), encodeUTF16(strings.Repeat("あいうえお", 5), BigEndian, true)...),
		append([]byte(") >>\nendobj\n"), bytes.Repeat([]byte("2 0 obj\n<< /Type /Page /Contents 3 0 R >>\nendobj\n"), 200)...)...,
	)

	// TAR-like header: ASCII filename followed by NUL padding.
	tarLike := make([]byte, 512)
	copy(tarLike, "deploy.ps1")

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
		{"utf32le_nobom", []byte{'a', 0, 0, 0, 'b', 0, 0, 0, 'c', 0, 0, 0, 'd', 0, 0, 0}},
		{"all_zeros", make([]byte, 256)},
		{"elf_header", append([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"), bytes.Repeat([]byte("A"), 64)...)},
		{"pe_header", append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00"), bytes.Repeat([]byte{0}, 64)...)},
		{"zip_header", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00")},
		{"png_header", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")},
		{"tar_header", tarLike},
		{"pdf_with_utf16be_title", pdfWithTitle},
		{"pdf_with_japanese_utf16be_title", pdfWithJapaneseTitle},
		{"tiny_binary_fixture", []byte("\x00TOKEN_BINARY")},
		{"short_nobom_under_min", []byte{'a', 0, 'b', 0, 'c', 0}},
		{"bom_plus_nul_byte", []byte{0xFF, 0xFE, 0x00}},
		{"midfile_empty_bom", []byte("hello\xFF\xFE\x00")},
		{"midfile_bom_plus_plain_ascii_nul", []byte("hello\n\xFF\xFETOKEN=12345\x00")},
		{"midfile_bom_plus_plain_ascii_nl_nul", []byte("hello\n\xFF\xFEKEY=12345\n\x00")},
		{"midfile_bom_plus_plain_ascii_zero_nul", []byte("hello\n\xFF\xFEAPIKEY=01234\x00")},
		{"bom_plus_plain_ascii_nl", []byte("\xFF\xFEKEY=12345\n")},
		{"bom_plus_plain_ascii_multiline_16", []byte("\xFF\xFEA=1\nB=2\nC=3\nD=4\n")},
		{"midfile_random_binary_le_bom", append([]byte("header\n"), randomWithLEBOM...)},
		{"midfile_random_binary_be_bom", append([]byte("header\n"), randomWithBEBOM...)},
		{"bom_plus_plain_ascii_long", []byte("\xFF\xFEAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")},
		{"bom_plus_plain_ascii_short", []byte("\xFF\xFETOKEN=1234")},
		{"bom_plus_two_nonascii_then_ascii", append([]byte{0xFF, 0xFE, 0x80, 0x81}, bytes.Repeat([]byte("AWS_SECRET=foo\n"), 100)...)},
		{"wrong_endian_bom", []byte{0xFF, 0xFE, 0x00, 'A', 0x00, 'B', 0x00, 'C', 0x00, 'D'}},
		{"bom_with_nul_unit", []byte{0xFF, 0xFE, 'a', 0, 0, 0, 'b', 0}},
		{"bom_with_unpaired_high_surrogate", []byte{0xFF, 0xFE, 0x00, 0xD8, 'a', 0}},
		{"bom_with_trailing_unpaired_high_surrogate", []byte{0xFF, 0xFE, 'a', 0, 0x00, 0xD8}},
		{"bom_with_unpaired_low_surrogate", []byte{0xFF, 0xFE, 0x00, 0xDC, 'a', 0}},
		{"bom_with_c0_control", []byte{0xFF, 0xFE, 'a', 0, 0x01, 0x00, 'b', 0}},
		{"bom_with_noncharacter_ffff", []byte{0xFF, 0xFE, 'a', 0, 0xFF, 0xFF, 'b', 0}},
		{"random_binary_with_le_bom", randomWithLEBOM},
		{"random_binary_with_be_bom", randomWithBEBOM},
		{"pcm_like_uint16", pcmLike},
		{"nul_separated_even", []byte(strings.Repeat("API_KEY=0123456789abcde\x00", 20))},
		{"nul_separated_odd", []byte(strings.Repeat("API_KEY=0123456789abcdef\x00", 20))},
		{"nul_separated_short", []byte(strings.Repeat("a=1\x00", 200))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Detect(tc.data)
			require.Equal(t, None, m.Encoding, "unexpected match %+v", m)
			require.Equal(t, 0, m.Offset)
			require.Equal(t, 0, m.BOMLen)
		})
	}
}

func TestDetectAllowsTruncatedSurrogateAtSniffBoundary(t *testing.T) {
	// A non-EOF sniff window ending right after a high surrogate must still be
	// recognized as UTF-16 so large files with an emoji straddling byte 8000 work.
	t.Run("bom", func(t *testing.T) {
		body := append(encodeUTF16(strings.Repeat("a", SniffBytes/2-1), LittleEndian, true), 0x3D, 0xD8, 0x11, 0xDD)
		m := Detect(body)
		require.Equal(t, LittleEndian, m.Encoding)
		require.Equal(t, 2, m.BOMLen)
	})
	t.Run("nobom", func(t *testing.T) {
		body := append(encodeUTF16(strings.Repeat("a", SniffBytes/2-1), LittleEndian, false), 0x3D, 0xD8, 0x11, 0xDD)
		m := Detect(body)
		require.Equal(t, LittleEndian, m.Encoding)
		require.Equal(t, 0, m.BOMLen)
	})
	t.Run("exact_sniff_prefix_ending_in_high_surrogate", func(t *testing.T) {
		prefix := append(encodeUTF16(strings.Repeat("a", SniffBytes/2-1), LittleEndian, false), 0x3D, 0xD8)
		require.Len(t, prefix, SniffBytes)
		m := DetectPrefix(prefix, true)
		require.Equal(t, LittleEndian, m.Encoding)
		require.Equal(t, 0, m.BOMLen)
	})
	t.Run("truncated_bom_only_is_ambiguous_with_utf32", func(t *testing.T) {
		m := DetectPrefix([]byte{0xFF, 0xFE}, true)
		require.Equal(t, None, m.Encoding)
	})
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
	decoded, err := DecodeString(t.Context(), string(raw), Match{Encoding: LittleEndian, Offset: 0, BOMLen: 0})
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
	_, err := DecodeString(ctx, raw, Match{Encoding: LittleEndian, Offset: 0, BOMLen: 2})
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

// singleShotErrReader returns data and a non-EOF error on the first Read.
type singleShotErrReader struct {
	data []byte
	err  error
	done bool
}

func (r *singleShotErrReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, r.err
}

// emptyOnceReader emits one (0, nil) read before delegating to r.
type emptyOnceReader struct {
	r       io.Reader
	emitted bool
}

func (r *emptyOnceReader) Read(p []byte) (int, error) {
	if !r.emitted {
		r.emitted = true
		return 0, nil
	}
	return r.r.Read(p)
}

// fixedChunkReader limits each Read to at most step bytes.
type fixedChunkReader struct {
	r    io.Reader
	step int
}

func (r *fixedChunkReader) Read(p []byte) (int, error) {
	if len(p) > r.step {
		p = p[:r.step]
	}
	return r.r.Read(p)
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
		// Surrogate pair split at byte 8 on 1-byte reads with BOM.
		emojiText := "🔑🔑$token=ghp_1234\r\n"
		got, err := io.ReadAll(NewAutoReader(iotest.OneByteReader(bytes.NewReader(encodeUTF16(emojiText, LittleEndian, true)))))
		require.NoError(t, err)
		require.Equal(t, emojiText, string(got))
	})

	t.Run("tolerates_single_empty_read", func(t *testing.T) {
		raw := encodeUTF16(text, LittleEndian, true)
		got, err := io.ReadAll(NewAutoReader(&emptyOnceReader{r: bytes.NewReader(raw), emitted: false}))
		require.NoError(t, err)
		require.Equal(t, text, string(got))
	})

	t.Run("short_and_empty_input", func(t *testing.T) {
		for _, in := range []string{"", "a", "short"} {
			got, err := io.ReadAll(NewAutoReader(strings.NewReader(in)))
			require.NoError(t, err)
			require.Equal(t, in, string(got))
		}
	})

	t.Run("zero_len_read_does_not_block", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		ar := NewAutoReader(pr)
		n, err := ar.Read(nil)
		require.NoError(t, err)
		require.Equal(t, 0, n)
	})

	t.Run("preserves_error_short_and_long", func(t *testing.T) {
		boom := errors.New("read failed")
		got, err := io.ReadAll(NewAutoReader(io.MultiReader(strings.NewReader("abc"), errReader{err: boom})))
		require.ErrorIs(t, err, boom)
		require.Equal(t, "abc", string(got))

		// Even when >= minBOMlessBytes arrive together with a non-EOF error,
		// AutoReader must not drop the error.
		payload := []byte("0123456789abcdef")
		got, err = io.ReadAll(NewAutoReader(&singleShotErrReader{data: payload, err: boom, done: false}))
		require.ErrorIs(t, err, boom)
		require.Equal(t, payload, got)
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

	t.Run("late_utf16_append_and_chunked_consistency", func(t *testing.T) {
		// 12 KB UTF-8 .env (with multi-byte UTF-8 straddling the 8,000-byte
		// window) + UTF-16LE appended via PowerShell >>, plus BOM-less leading
		// CJK UTF-16LE. Bulk, 8-byte chunks, and 1-byte chunks must all match.
		prefix := strings.Repeat("# ordinary config line with café\r\n", 350) // ~12 KB
		late := "GITHUB_TOKEN=ghp_1234567890abcdef # 日本\r\n"
		cases := []struct {
			name string
			raw  []byte
			want string
		}{
			{"late_12kb_utf16le", append([]byte(prefix), encodeUTF16(late, LittleEndian, false)...), prefix + late},
			{"late_12kb_utf16le_odd_no_nl", append([]byte(prefix+"KEY="), encodeUTF16(late, LittleEndian, false)...), prefix + "KEY=" + late},
			{"late_12kb_utf16le_bom", append([]byte(prefix), encodeUTF16(late, LittleEndian, true)...), prefix + late},
			{"signal_straddling_8000_bom", append(bytes.Repeat([]byte("a"), SniffBytes-1), encodeUTF16(late, LittleEndian, true)...), strings.Repeat("a", SniffBytes-1) + late},
			{"signal_near_8000_bom_and_nul", append(bytes.Repeat([]byte("a"), 7950), encodeUTF16(late, LittleEndian, true)...), strings.Repeat("a", 7950) + late},
			{"signal_near_8000_utf8_before_bom", append([]byte(strings.Repeat("a", 7948)+"é"), encodeUTF16(late, LittleEndian, true)...), strings.Repeat("a", 7948) + "é" + late},
			{"signal_near_8000_utf16be_after_nl", append(append(bytes.Repeat([]byte("a"), 7949), '\n'), encodeUTF16(strings.Repeat(late, 10), BigEndian, false)...), strings.Repeat("a", 7949) + "\n" + strings.Repeat(late, 10)},
			{"signal_straddling_8000_nobom", append(bytes.Repeat([]byte("a"), SniffBytes-2), encodeUTF16(late, LittleEndian, false)...), strings.Repeat("a", SniffBytes-2) + late},
			{"short_mixed_utf8_utf16le", append([]byte("# comment\n"), encodeUTF16(late, LittleEndian, false)...), "# comment\n" + late},
			{"nobom_leading_cjk_long", encodeUTF16(strings.Repeat("日本語秘密", 7)+"\r\n"+strings.Repeat(late, 4), LittleEndian, false), strings.Repeat("日本語秘密", 7) + "\r\n" + strings.Repeat(late, 4)},
			{"latin1_line1_then_late_12kb_utf16le", append([]byte("# Copyright \xA9 2026\n"+strings.Repeat("FOO=bar\n", 1500)), encodeUTF16(late, LittleEndian, false)...), "# Copyright \xA9 2026\n" + strings.Repeat("FOO=bar\n", 1500) + late},
			{"nobom_leading_cjk", encodeUTF16("日本語\r\n"+late, LittleEndian, false), "日本語\r\n" + late},
			{"utf8_prefix_then_nobom_cjk_short", append([]byte("ééé=SECRET\nKEY="), encodeUTF16("日本語\r\n"+late, LittleEndian, false)...), "ééé=SECRET\nKEY=日本語\r\n" + late},
			{"utf8_prefix_then_nobom_cjk_large", append([]byte("ééé=SECRET\nKEY="), encodeUTF16("日本語\r\n"+strings.Repeat(late, 150), LittleEndian, false)...), "ééé=SECRET\nKEY=日本語\r\n" + strings.Repeat(late, 150)},
			{"utf8_prefix_then_bom_japanese_8kb", append([]byte("# header\n"), encodeUTF16(strings.Repeat("あいうえおかきくけこ\n", 450)+"TOKEN_LATE=ghp_1234567890abcdef\n", LittleEndian, true)...), "# header\n" + strings.Repeat("あいうえおかきくけこ\n", 450) + "TOKEN_LATE=ghp_1234567890abcdef\n"},
			{"late_12kb_then_bom_japanese_8kb", append([]byte(prefix), encodeUTF16(strings.Repeat("あいうえおかきくけこ\n", 450)+"TOKEN_LATE=ghp_1234567890abcdef\n", LittleEndian, true)...), prefix + strings.Repeat("あいうえおかきくけこ\n", 450) + "TOKEN_LATE=ghp_1234567890abcdef\n"},
			{"utf8_prefix_then_bom_cjk_no_nul_over_8kb", append(bytes.Repeat([]byte("a"), 7950), encodeUTF16(strings.Repeat("日本語秘密鍵", 700)+"TOKEN_LATE=ghp_1234567890abcdef\n", LittleEndian, true)...), strings.Repeat("a", 7950) + strings.Repeat("日本語秘密鍵", 700) + "TOKEN_LATE=ghp_1234567890abcdef\n"},
			{"key_eq_then_bom_utf16le", append([]byte("KEY="), encodeUTF16("ghp_1234567890abcdef", LittleEndian, true)...), "KEY=ghp_1234567890abcdef"},
		}
		for _, tc := range cases {
			for _, step := range []int{0, 8, 1} {
				var src io.Reader = bytes.NewReader(tc.raw)
				if step > 0 {
					src = &fixedChunkReader{r: src, step: step}
				}
				got, err := io.ReadAll(NewAutoReader(src))
				require.NoError(t, err, "%s step=%d", tc.name, step)
				require.Equal(t, tc.want, string(got), "%s step=%d", tc.name, step)
			}
		}
	})

	t.Run("long_clean_utf8_transitions_to_passthrough", func(t *testing.T) {
		longUTF8 := strings.Repeat("clean line with café 🔑\n", 6000) // > 100 KB
		got, err := io.ReadAll(NewAutoReader(&fixedChunkReader{r: strings.NewReader(longUTF8), step: 13}))
		require.NoError(t, err)
		require.Equal(t, longUTF8, string(got))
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
		longCJK := strings.Repeat("日本語秘密鍵", 20)
		for name, raw := range map[string][]byte{
			"backspace":             append(encodeUTF16(line, enc, true), unit('\b')...),
			"nul":                   append(encodeUTF16(line, enc, true), unit(0)...),
			"unpaired_surrogate":    append(append(encodeUTF16(line, enc, true), unit(0xD800)...), unit('a')...),
			"trailing_byte":         append(encodeUTF16(line, enc, true), '\n'),
			"trailing_byte_nobom":   append(encodeUTF16(line, enc, false), '\n'),
			"non_ascii_bom_one_bad": append(encodeUTF16(longCJK, enc, true), unit(0)...),
		} {
			m := Detect(raw)
			require.Equal(t, enc, m.Encoding, name)
			decoded, err := DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			if name == "non_ascii_bom_one_bad" {
				require.True(t, strings.HasPrefix(decoded, longCJK), name)
				continue
			}
			require.True(t, strings.HasPrefix(decoded, line), name)
			if strings.HasPrefix(name, "trailing_byte") {
				require.Equal(t, line+"\n", decoded, name)
			}
		}
	}
}

func TestDecodeMixedEncodings(t *testing.T) {
	const (
		ascii    = "API_KEY=0123456789abcdef\n" // odd length (25 bytes)
		wide     = "$token = \"secret-value\" # 日本\r\n"
		appended = "$token = \"secret-value\"\r\n"
	)
	long := strings.Repeat("padding line\r\n", 3000)
	env12KB := strings.Repeat("# an ordinary line of settings, nothing to see\r\n", 250) // 12,000 bytes (> SniffBytes)

	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		for _, tc := range []struct {
			name string
			raw  []byte
			want []string
		}{
			{"even_ascii_appended", append(encodeUTF16(wide, enc, true), ascii+" "...), []string{wide, ascii}},
			{"odd_ascii_appended", append(encodeUTF16(wide, enc, true), ascii...), []string{wide, ascii}},
			{"utf8_non_ascii_appended", append(encodeUTF16(wide, enc, true), "API_KEY=0123456789 café\nTOKEN=12345\n"...), []string{wide, "API_KEY=0123456789 café\nTOKEN=12345\n"}},
			{"ascii_appended_past_sniff_window", append(encodeUTF16(wide+long, enc, true), ascii...), []string{wide + long, ascii}},
			{"ascii_in_the_middle", append(append(encodeUTF16(wide, enc, true), ascii...), encodeUTF16("later = 1\n", enc, false)...), []string{wide, ascii, "later = 1\n"}},
			{"odd_ascii_in_the_middle_then_bom", append(append(encodeUTF16(wide, enc, true), ascii...), encodeUTF16("later = 1\n", enc, true)...), []string{wide, ascii, "later = 1\n"}},
			{"long_ascii_appended", append(encodeUTF16(wide, enc, true), long+ascii...), []string{wide, long + ascii}},
			{"short_utf16_appended_to_long_even_ascii", append([]byte(strings.Repeat(ascii, 100)), encodeUTF16(appended, enc, false)...), []string{strings.Repeat(ascii, 100) + appended}},
			{"short_utf16_appended_to_long_odd_ascii", append([]byte(strings.Repeat(ascii, 101)), encodeUTF16(appended, enc, false)...), []string{strings.Repeat(ascii, 101) + appended}},
			{"utf16_appended_past_8000_bytes", append([]byte(env12KB), encodeUTF16("GITHUB_TOKEN=ghp_1234567890abcdef\r\n", enc, false)...), []string{env12KB + "GITHUB_TOKEN=ghp_1234567890abcdef\r\n"}},
			{"utf16_bom_appended_to_odd_utf8_with_unicode", append([]byte("# café — config!\n"), encodeUTF16(wide, enc, true)...), []string{"# café — config!\n" + wide}},
			{"utf16_nobom_appended_to_utf8_with_cyrillic", append([]byte("# привет мир!\n"), encodeUTF16(appended, enc, false)...), []string{"# привет мир!\n" + appended}},
			{"utf16_appended_to_short_odd_prefix", append([]byte("A=1"), encodeUTF16("ghp_1234567890abcdef", enc, false)...), []string{"A=1ghp_1234567890abcdef"}},
			{"utf16_appended_to_short_key_prefix", append([]byte("KEY="), encodeUTF16("sk_live_1234567890", enc, false)...), []string{"KEY=sk_live_1234567890"}},
			{"utf16_appended_to_even_ascii", append([]byte(ascii+" "), encodeUTF16(strings.Repeat("x = 1\n", 9), enc, false)...), []string{ascii, strings.Repeat("x = 1\n", 9)}},
			{"utf16_appended_to_odd_ascii", append([]byte(ascii), encodeUTF16(strings.Repeat("x = 1\n", 9), enc, false)...), []string{ascii, strings.Repeat("x = 1\n", 9)}},
		} {
			m := Detect(tc.raw)
			require.NotEqual(t, None, m.Encoding, "%s (enc=%d)", tc.name, enc)
			decoded, err := DecodeString(t.Context(), string(tc.raw), m)
			require.NoError(t, err)
			for _, want := range tc.want {
				require.Contains(t, decoded, want, "%s (enc=%d)", tc.name, enc)
			}
			var r io.Reader = NewReader(iotest.OneByteReader(bytes.NewReader(tc.raw[m.Offset+m.BOMLen:])), m.Encoding)
			if m.Offset > 0 {
				r = io.MultiReader(bytes.NewReader(tc.raw[:m.Offset]), r)
			}
			streamed, err := io.ReadAll(r)
			require.NoError(t, err)
			require.Equal(t, decoded, string(streamed), "%s (enc=%d)", tc.name, enc)
		}
	}

	// Non-ASCII scripts whose UTF-16 byte pairs happen to look like ASCII
	// (Hiragana, Devanagari/Indic, Korean Compatibility Jamo, Box-Drawing,
	// repeated Kanji) must not be misread as single-byte text.
	for _, text := range []string{
		strings.Repeat("あなたのための", 20) + wide,
		strings.Repeat("नमस्तेदो", 20) + wide,
		strings.Repeat("ㄱㄴㄷㄹㅁㅂㅅㅇ", 20) + wide,
		strings.Repeat("════════", 20) + wide,
		strings.Repeat("本", 20) + wide,
		strings.Repeat("本", 7) + "言" + wide,
	} {
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			decoded, err := DecodeString(t.Context(), string(encodeUTF16(text, enc, false)), Match{Encoding: enc, Offset: 0, BOMLen: 0})
			require.NoError(t, err)
			require.Equal(t, text, decoded)
		}
	}
	// Even if a pathological CJK sequence whose bytes are all printable ASCII
	// triggers ASCII passthrough, alignment must recover for the text after it.
	misread := strings.Repeat("本", 20) + "漢" + wide
	for _, enc := range []Encoding{LittleEndian, BigEndian} {
		decoded, err := DecodeString(t.Context(), string(encodeUTF16(misread, enc, false)), Match{Encoding: enc, Offset: 0, BOMLen: 0})
		require.NoError(t, err)
		require.True(t, strings.HasSuffix(decoded, wide), decoded)
	}

	// Regression tests for subtle mixed-encoding and boundary edge cases.
	t.Run("no_stall_on_odd_ascii_before_4byte_utf8", func(t *testing.T) {
		for _, tc := range []struct {
			raw        []byte
			bomLen     int
			wantDetect bool
		}{
			{[]byte("\xFF\xFEX\x000123456789abcdef01234567a🔑123456789"), 2, false},
			{append(encodeUTF16(strings.Repeat("x", 20), LittleEndian, false), []byte(strings.Repeat("a", 21)+"😀")...), 0, true},
			{append(encodeUTF16("w\n", LittleEndian, false), []byte("0123456789abcdefa😀SECRET=ghp_1234")...), 0, false},
		} {
			m := Match{Encoding: LittleEndian, Offset: 0, BOMLen: tc.bomLen}
			if tc.wantDetect {
				m = Detect(tc.raw)
				require.Equal(t, LittleEndian, m.Encoding)
			}
			str, err := DecodeString(t.Context(), string(tc.raw), m)
			require.NoError(t, err)
			require.True(t, utf8.ValidString(str))
			for _, step := range []int{1, 2, 3, 4, 5, 8, 9, 17} {
				got := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(tc.raw[m.Offset+m.BOMLen:])), m.Encoding), step)
				require.Equal(t, str, string(tc.raw[:m.Offset])+string(got), "step=%d", step)
			}
		}
	})

	t.Run("split_utf32le_bom_in_utf8_run_parity", func(t *testing.T) {
		raw := append(encodeUTF16("w\n", LittleEndian, false), []byte("0123456789abcdefg\xFF\xFE\x00\x00A\x00")...)
		m := Match{Encoding: LittleEndian, Offset: 0, BOMLen: 0}
		str, err := DecodeString(t.Context(), string(raw), m)
		require.NoError(t, err)
		for _, step := range []int{1, 2, 3, 4, 5, 8, 9, 17} {
			got := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(raw)), LittleEndian), step)
			require.Equal(t, str, string(got), "step=%d", step)
		}
	})

	t.Run("utf8_multibyte_straddling_8000_before_utf16", func(t *testing.T) {
		prefix := strings.Repeat("a", 7999) + "é" + strings.Repeat("a", 3999)
		secret := "GITHUB_TOKEN=ghp_1234567890abcdef\r\n"
		raw := append([]byte(prefix), encodeUTF16(secret, LittleEndian, false)...)
		m := Detect(raw)
		require.Equal(t, LittleEndian, m.Encoding)
		decoded, err := DecodeString(t.Context(), string(raw), m)
		require.NoError(t, err)
		require.Equal(t, prefix+secret, decoded)
	})

	t.Run("utf8_utf16_utf8_sandwich", func(t *testing.T) {
		head := "FOO=bar\n"
		mid := "GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef\r\n"
		tail := strings.Repeat("DB_HOST=localhost\n", 10)
		for _, bom := range []bool{false, true} {
			raw := bytes.Join([][]byte{[]byte(head), encodeUTF16(mid, LittleEndian, bom), []byte(tail)}, nil)
			m := Detect(raw)
			require.Equal(t, LittleEndian, m.Encoding, "bom=%v", bom)
			decoded, err := DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.Equal(t, head+mid+tail, decoded)
		}
	})

	t.Run("large_nobom_utf16le_starting_with_newline", func(t *testing.T) {
		text := "\n" + strings.Repeat("TOKEN=ghp_1234\n", 1000) + "# 日本語\n"
		raw := encodeUTF16(text, LittleEndian, false)
		m := Detect(raw)
		require.Equal(t, LittleEndian, m.Encoding)
		require.Equal(t, 0, m.Offset)
		decoded, err := DecodeString(t.Context(), string(raw), m)
		require.NoError(t, err)
		require.Equal(t, text, decoded)
	})

	t.Run("latin1_prefix_and_indic_leading", func(t *testing.T) {
		// Latin-1 copyright sign early in a 10 KB .env followed by BOM UTF-16LE.
		latin1BOM := append([]byte("# Copyright \xA9 2026\n"+strings.Repeat("A=1\n", 2500)), encodeUTF16("TOKEN=ghp_1234\r\n", LittleEndian, true)...)
		m := Detect(latin1BOM)
		require.Equal(t, LittleEndian, m.Encoding)
		decoded, err := DecodeString(t.Context(), string(latin1BOM), m)
		require.NoError(t, err)
		require.Contains(t, decoded, "TOKEN=ghp_1234")

		// Odd-offset Latin-1 byte before BOM-less UTF-16LE.
		latin1Odd := append([]byte("# Copyrigh \xA9 2026 Acme!\n"), encodeUTF16("GITHUB_TOKEN=ghp_1234567890abcdef", LittleEndian, false)...)
		m = Detect(latin1Odd)
		require.Equal(t, LittleEndian, m.Encoding)
		decoded, err = DecodeString(t.Context(), string(latin1Odd), m)
		require.NoError(t, err)
		require.Contains(t, decoded, "GITHUB_TOKEN=ghp_1234567890abcdef")

		// Pure BOM-less UTF-16LE starting with 8 ASCII-byte Kanji + '話'.
		kanjiText := "本本本本本本本本話\r\n$token=ghp_1234"
		m = Detect(encodeUTF16(kanjiText, LittleEndian, false))
		require.Equal(t, LittleEndian, m.Encoding)
		require.Equal(t, 0, m.Offset)

		// Pure BOM-less UTF-16LE and UTF-16BE starting with Gurmukhi U+0A85 (0x0A 0x85).
		indicText := "ਅ\r\n$token=ghp_1234"
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			raw := encodeUTF16(indicText, enc, false)
			m = Detect(raw)
			require.Equal(t, enc, m.Encoding)
			require.Equal(t, 0, m.Offset)
			decoded, err = DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.Equal(t, indicText, decoded)
		}

		// BOM-less UTF-16LE whose first two runes form FF FE or FE FF across
		// byte 1..2 must still be detected cleanly as LE at offset 0.
		for _, text := range []string{
			"\uFF41\u30FE\r\n$token = \"secret\"\r\n",
			"\uFE41\u00FF\r\n$token = \"secret\" # 日本\r\n",
		} {
			raw := encodeUTF16(text, LittleEndian, false)
			m = Detect(raw)
			require.Equal(t, LittleEndian, m.Encoding)
			require.Equal(t, 0, m.Offset)
			decoded, err = DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.Equal(t, text, decoded)
		}

		// >8 KB BOM-less UTF-16 starting with CJK must keep Offset == 0 so the
		// leading CJK runes are decoded rather than copied as raw invalid UTF-8.
		largeCJK := "日本語\r\n" + strings.Repeat("$token = \"secret-value\"\r\n", 400)
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			raw := encodeUTF16(largeCJK, enc, false)
			m = Detect(raw)
			require.Equal(t, enc, m.Encoding)
			require.Equal(t, 0, m.Offset)
			decoded, err = DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.True(t, utf8.ValidString(decoded))
			require.Equal(t, largeCJK, decoded)
		}

		// A 1-byte non-newline prefix before a UTF-16 BOM must pick the BOM
		// match at offset 1 rather than flipping to BE at offset 0 and eating
		// the first secret character.
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			raw := append([]byte("a"), encodeUTF16("ghp_1234567890abcdef", enc, true)...)
			m = Detect(raw)
			require.Equal(t, enc, m.Encoding, "enc=%d", enc)
			require.Equal(t, 1, m.Offset, "enc=%d", enc)
			require.Equal(t, 2, m.BOMLen, "enc=%d", enc)
			decoded, err = DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err)
			require.Equal(t, "aghp_1234567890abcdef", decoded)
		}

		// Valid UTF-8 prefixes (even/odd, with/without newline or multi-byte
		// UTF-8) before BOM-less UTF-16LE starting with non-ASCII runes must
		// keep Offset at the UTF-16 start instead of jumping to 0 and garbling
		// the UTF-8 prefix.
		for _, tc := range []struct {
			name    string
			prefix  string
			trailer string
		}{
			{"multibyte_multiline_even", "ééé=SECRET\nKEY=", ""},
			{"multibyte_multiline_odd_with_trailer", "é=SECRET1\nKEY=", "X"},
			{"ascii_multiline_even", "A=SECRET_12\nK=", ""},
			{"ascii_singleline_even", "KEY=SECRET_123", ""},
			{"ascii_short_key_even", "KEY=", ""},
		} {
			body := "日本語\r\n$token = \"ghp_1234567890abcdef\"\r\n"
			raw := append(append([]byte(tc.prefix), encodeUTF16(body, LittleEndian, false)...), tc.trailer...)
			m = Detect(raw)
			require.Equal(t, LittleEndian, m.Encoding, tc.name)
			require.Equal(t, len(tc.prefix), m.Offset, tc.name)
			decoded, err = DecodeString(t.Context(), string(raw), m)
			require.NoError(t, err, tc.name)
			require.Equal(t, tc.prefix+body+tc.trailer, decoded, tc.name)
		}

		// UTF-8 prefix followed by a UTF-16 BOM and >8 KB of Japanese or
		// Chinese lines (low ASCII ratio, streak == 1) must be detected on
		// both full inputs and truncated 8 KB Git sniff prefixes so secrets
		// after the CJK body are decoded.
		for _, enc := range []Encoding{LittleEndian, BigEndian} {
			for _, tc := range []struct {
				name   string
				prefix string
				cjk    string
			}{
				{"japanese_short_prefix", "# header\n", strings.Repeat("あいうえおかきくけこ\n", 450)},
				{"japanese_12kb_prefix", env12KB, strings.Repeat("あいうえおかきくけこ\n", 450)},
				{"chinese_short_prefix", "# header\n", strings.Repeat("中文配置说明：包含大本水火和木用白空\n", 300)},
			} {
				tail := "TOKEN_LATE=ghp_1234567890abcdef\n"
				raw := append([]byte(tc.prefix), encodeUTF16(tc.cjk+tail, enc, true)...)
				m = Detect(raw)
				require.Equal(t, enc, m.Encoding, "%s enc=%d", tc.name, enc)
				require.Equal(t, len(tc.prefix), m.Offset, "%s enc=%d", tc.name, enc)
				require.Equal(t, 2, m.BOMLen, "%s enc=%d", tc.name, enc)
				if len(tc.prefix) < SniffBytes {
					mt := DetectPrefix(raw[:SniffBytes], true)
					require.Equal(t, m, mt, "%s truncated enc=%d", tc.name, enc)
				}
				decoded, err = DecodeString(t.Context(), string(raw), m)
				require.NoError(t, err, "%s enc=%d", tc.name, enc)
				require.Equal(t, tc.prefix+tc.cjk+tail, decoded, "%s enc=%d", tc.name, enc)
			}
		}
	})
}

func FuzzDecodeAndReader(f *testing.F) {
	f.Add(encodeUTF16("hello 🔑 world\r\n", LittleEndian, true), false)
	f.Add(encodeUTF16("hello 🔑 world\r\n", BigEndian, false), true)
	f.Add([]byte{0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00, 0x42}, false)
	f.Add([]byte{0x00, 0x00, 0xFE, 0xFF, 0x00}, true)
	f.Add(append(encodeUTF16("wide\n", LittleEndian, true), "single-byte café text, then\nw\x00i\x00d\x00e\x00"...), false)
	f.Add(append(encodeUTF16("wide\n", LittleEndian, true), "0123456789abcdefX\xFF\xFEw\x00i\x00d\x00e\x00"...), false)
	f.Add([]byte("X0X0X0X0X0X0X0X0000000000000000000000000000000000000000000000\x00"), true)
	f.Add([]byte("X\x000123456789abcdef01234567a🔑123456789"), false)
	f.Add(append(encodeUTF16("w\n", LittleEndian, false), []byte("0123456789abcdefg\xFF\xFE\x00\x00A\x00")...), false)
	f.Fuzz(func(t *testing.T, data []byte, bigEndian bool) {
		Detect(data)
		enc := LittleEndian
		if bigEndian {
			enc = BigEndian
		}
		str, err := DecodeString(t.Context(), string(data), Match{Encoding: enc, Offset: 0, BOMLen: 0})
		require.NoError(t, err)
		require.True(t, utf8.ValidString(str))

		streamed, err := io.ReadAll(NewReader(bytes.NewReader(data), enc))
		require.NoError(t, err)
		require.Equal(t, str, string(streamed))

		if len(data) <= 256 {
			for _, step := range []int{1, 2, 3, 4, 5, 9} {
				small := readSmallChunks(t, NewReader(iotest.OneByteReader(bytes.NewReader(data)), enc), step)
				require.Equal(t, str, string(small), "step=%d", step)
			}
		}
	})
}

func BenchmarkDetectUTF8(b *testing.B) {
	data := bytes.Repeat([]byte("func example(x int) int { return x + 1 }\n"), 2000) // ~82 KB
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if m := Detect(data); m.Encoding != None {
			b.Fatal("unexpected detection")
		}
	}
}

func BenchmarkDetectUTF16(b *testing.B) {
	data := encodeUTF16(strings.Repeat("$token = \"xoxb-114710497465-0752917034236\"\r\n", 1000), LittleEndian, false)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if m := Detect(data); m.Encoding != LittleEndian {
			b.Fatal("expected LittleEndian")
		}
	}
}

func BenchmarkDecodeString(b *testing.B) {
	raw := string(encodeUTF16(strings.Repeat("$token = \"xoxb-114710497465-0752917034236\"\r\n", 2000), LittleEndian, true))
	m := Match{Encoding: LittleEndian, Offset: 0, BOMLen: 2}
	ctx := b.Context()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		out, err := DecodeString(ctx, raw, m)
		if err != nil || len(out) == 0 {
			b.Fatal(err)
		}
	}
}

func BenchmarkReader(b *testing.B) {
	raw := encodeUTF16(strings.Repeat("$token = \"xoxb-114710497465-0752917034236\"\r\n", 2000), LittleEndian, false)
	buf := make([]byte, 100*1_000)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		r := NewReader(bytes.NewReader(raw), LittleEndian)
		for {
			_, err := r.Read(buf)
			if err == io.EOF {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}
