package codec

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

const (
	utf16LE = false
	utf16BE = true
)

func encodeUTF16(s string, bigEndian bool) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			b.WriteByte(byte(u >> 8))
			b.WriteByte(byte(u))
		} else {
			b.WriteByte(byte(u))
			b.WriteByte(byte(u >> 8))
		}
	}
	return b.String()
}

func newUTF16Reader(source io.Reader) *UTF16Reader {
	//nolint:exhaustruct // The other fields are state.
	return &UTF16Reader{Source: source}
}

func TestDecodeUTF16(t *testing.T) {
	for name, text := range map[string]string{
		"ascii":              "$token = \"abc\"\r\n",
		"minimum":            "a=1\n",
		"banner":             strings.Repeat("#", 40) + "\r\n# config\r\n",
		"latin":              "Schlüssel = \"clé\"\r\n",
		"emoji":              "key 🔑 = value 🚀\r\n",
		"replacement":        "lossy \ufffd text\r\n",
		"box drawing":        "head\r\n" + strings.Repeat("─", 40) + "\r\nkey = value\r\n",
		"chinese":            "注释：以上配置\r\nkey = value\r\n注意：分组讨论将自动录制\r\n",
		"chinese ascii tail": "水中有白兔",
		"chinese ascii long": "水中有白兔水中有白兔",
		"chinese ascii line": "水中有白兔key = value\n水中有白兔",
		"mixed kana cjk":     "あ水中有白兔",
		"japanese":           "かきくけこさしすせそたちつてとなにぬねの\r\nkey = value\r\n　　　　上記の設定\r\n",
		"korean":             "비밀번호를 입력하세요\r\nkey = value\r\n",
		"thai":               "กรุณากรอกรหัสผ่านของคุณที่นี่\r\nkey = value\r\n",
		"hindi":              "कृपया अपना पासवर्ड यहाँ दर्ज करें\r\nkey = value\r\n",
		"gujarati":           "તમારો પાસવર્ડ અહીં દાખલ કરો\r\nkey = value\r\n",
		"kana only":          strings.Repeat("あいうえおかきくけこ", 5) + "\r\n" + strings.Repeat("てとなに", 5),
		"cyrillic":           "Введите пароль здесь пожалуйста\r\nkey = value\r\n",
		"only newline":       "\r\n",
		"repeated":           strings.Repeat("中", 30) + "\r\n" + strings.Repeat("中", 30),
		"repeated two":       strings.Repeat("上海", 30) + "\r\n" + strings.Repeat("海上", 30),
	} {
		t.Run(name, func(t *testing.T) {
			for _, order := range []bool{utf16LE, utf16BE} {
				require.Equal(t, text, DecodeUTF16(encodeUTF16("\ufeff"+text, order)), "bigEndian=%v", order)
			}
		})
	}

	// Without a byte-order mark, decoding starts at the first ASCII character.
	for _, text := range []string{
		"$token = \"abc\"\r\n", "key = 1\n", strings.Repeat("#", 40) + "\r\n",
		"# clé 上 🔑\r\nkey = value\r\n", "# é\r\nkey = value\r\n", "; 设置 🔑 上\r\nkey = value\r\n",
		"é = value\r\n", "éA設定TOKEN_123456", "ÿ設定TOKEN_123456\r\n", "«clé»: 上TOKEN_123456",
	} {
		for _, order := range []bool{utf16LE, utf16BE} {
			require.Equal(t, text, DecodeUTF16(encodeUTF16(text, order)), "bigEndian=%v", order)
		}
	}
}

// ASCII reads the same in both byte orders, so without a byte-order mark only the
// text around a token tells whether its first or last character belongs to it.
func TestDecodeUTF16FindsByteOrder(t *testing.T) {
	const token = "TOKEN_123456"
	for name, words := range map[string][3]string{
		"chinese":  {"数据库 连接配置", "密钥", "请勿外传 服务器"},
		"japanese": {"データベース 接続の設定", "鍵は", "です 公開しないでください"},
		"korean":   {"데이터베이스 연결 설정", "비밀키", "외부에 공개하지 마세요"},
		"russian":  {"Настройки подключения к базе", "ключ", "не публикуйте этот файл"},
		"greek":    {"Ρυθμίσεις σύνδεσης βάσης", "κλειδί", "μην το δημοσιεύσετε"},
		"arabic":   {"إعدادات اتصال قاعدة البيانات", "المفتاح", "لا تنشر هذا الملف"},
		"hindi":    {"डेटाबेस कनेक्शन सेटिंग्स", "कुंजी", "इस फ़ाइल को साझा न करें"},
		"thai":     {"การตั้งค่า เชื่อมต่อฐานข้อมูล", "รหัสลับ", "อย่าเผยแพร่ ไฟล์นี้"},
	} {
		t.Run(name, func(t *testing.T) {
			first, rest, _ := strings.Cut(words[0], " ")
			text := " " + rest + "\n" + words[1] + token + words[2] + "\n" + words[0] + "\n"
			for _, order := range []bool{utf16LE, utf16BE} {
				// Leading non-ASCII UTF-16 at the start of input decodes too.
				require.Equal(t, first+text, DecodeUTF16(encodeUTF16(first+text, order)), "bigEndian=%v", order)
				require.Equal(t, "A=1\n#"+text, DecodeUTF16("A=1\n"+encodeUTF16("#"+text, order)), "appended, bigEndian=%v", order)
			}
		})
	}
}

func TestDecodeUTF16Mixed(t *testing.T) {
	const (
		token = "API_KEY=not-a-real-secret-123456"
		bom   = "\ufeff"
	)
	le := func(s string) string { return encodeUTF16(s, utf16LE) }
	be := func(s string) string { return encodeUTF16(s, utf16BE) }

	for name, tc := range map[string]struct{ in, want string }{
		"PowerShell append to UTF-8":        {"A=1\r\n" + le(token+"\r\n"), "A=1\r\n" + token + "\r\n"},
		"append at an even offset":          {"AB=1\r\n" + le(token+"\r\n"), "AB=1\r\n" + token + "\r\n"},
		"append to non-ASCII UTF-8":         {"ééé=日本語\n" + le(token+" é\n"), "ééé=日本語\n" + token + " é\n"},
		"append to UTF-8 with replacement":  {"lossy \ufffd text\n" + le(token+"\n"), "lossy \ufffd text\n" + token + "\n"},
		"append that starts with non-ASCII": {"A=1\r\n" + le("# é 设置\r\n"+token), "A=1\r\n# é 设置\r\n" + token},
		"append without a newline":          {"A=1" + le(token), "A=1" + token},
		"append past 100 KB":                {strings.Repeat("# line\n", 20_000) + le(token), strings.Repeat("# line\n", 20_000) + token},
		"big-endian append":                 {"A=1\n" + be(token+"\n"), "A=1\n" + token + "\n"},
		"big-endian append with CJK":        {"A=1\n" + be("# 設定\nkey = value\n"), "A=1\n# 設定\nkey = value\n"},
		"big-endian append without C1":      {"A=1\n" + be("# 設\nkey = value\n"), "A=1\n# 設\nkey = value\n"},
		"leading U+4E00 before token":       {le("一一TOKEN_123456"), "一一TOKEN_123456"},
		"leading wide spaces before token":  {le("　　　　設定\r\n" + token), "　　　　設定\r\n" + token},
		"C string before UTF-16":            {"prefix\x00AWS_KEY=1234" + le("some_utf16_string"), "prefix\x00AWS_KEY=1234some_utf16_string"},
		"short LF line in the middle":       {le(bom+"A=1\n") + "TOKEN_1234\n" + le(token), "A=1\nTOKEN_1234\n" + token},
		"shell append to UTF-16":            {le(bom+"A=1\r\n") + token + "\n", "A=1\r\n" + token + "\n"},
		"shell append to big-endian":        {be(bom+"A=1\r\n") + token + "\n", "A=1\r\n" + token + "\n"},
		"shell append to Japanese":          {le(bom+"かきくけこ\r\n") + token + "\n", "かきくけこ\r\n" + token + "\n"},
		"shell append without a newline":    {le(bom+"A=1") + token + "\n", "A=1" + token + "\n"},
		"UTF-8 after an appended ASCII run": {le("NAME=1\r\n") + token + " é日本\n", "NAME=1\r\n" + token + " é日本\n"},
		"UTF-8, UTF-16, UTF-8":              {"# é\n" + le(token+"\r\n") + token + "\n", "# é\n" + token + "\r\n" + token + "\n"},
		"UTF-16, UTF-8, UTF-16":             {le(bom+"A=1\r\n") + token + "\n" + le(token+"\r\n"), "A=1\r\n" + token + "\n" + token + "\r\n"},
		"append to Latin-1":                 {"# \xe9t\xe9\r\n" + le("é設定"+token+"\r\n"), "# \xe9t\xe9\r\né設定" + token + "\r\n"},
		"short plain line at the end":       {le(bom+"A=1\r\n") + "TOKEN_123456\n", "A=1\r\nTOKEN_123456\n"},
		"short plain line in the middle":    {le(bom+"A=1\r\n") + "B=22\r\n" + le(token), "A=1\r\nB=22\r\n" + token},
		"short plain text at the end":       {be(bom+"A=1\r\n") + "TOKEN_12", "A=1\r\nTOKEN_12"},
		"UTF-16 string inside a PDF":        {"/Title (" + be(bom+"設定"+token) + ") /Producer (Microsoft Word)", "/Title (設定" + token + ") /Producer (Microsoft Word)"},
		"unpaired surrogate":                {le("NAME=1\r\n") + "\x00\xd8" + le(token), "NAME=1\r\n\x00\xd8" + token},
		"truncated unit":                    {le(token) + "x", token + "x"},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, DecodeUTF16(tc.in)) })
	}

	// Plain text keeps every byte, whatever it opens with.
	for _, plain := range []string{
		"-----BEGIN KEY-----\nabc\n", "    key = value\n", strings.Repeat("#", 40) + "\n", "\r\n\r\nkey = value\r\n",
		"________\n" + token, "AAAAB3NzaC1yc2EAAAADAQAB\n", "-=-=-=-=-=-=-=-=-=-=\n", "0000000000000000000000\n", "xxxxxxxx" + token,
		"\nfunc main() {\n\n\t\treturn\n}\n", "}\n\n\t}\n\n}\n\n\t" + token, "1000 2000 0x00000000\n", "\n\n\n\n\n\n\n\nkey=value\n",
	} {
		for _, order := range []bool{utf16LE, utf16BE} {
			require.Equal(t, "A=1\r\n"+plain, DecodeUTF16(encodeUTF16(bom+"A=1\r\n", order)+plain), "bigEndian=%v", order)
		}
	}

	// Both little-endian and big-endian text keep all of a token between any
	// two characters.
	for b := range 256 {
		require.Contains(t, DecodeUTF16(string([]byte{byte(b), 0x90})+le(token+"設定")), token, "after byte %#x", b)
		require.Contains(t, DecodeUTF16(string([]byte{0x90, byte(b)})+be(token+"設定")), token, "after byte %#x", b)
	}

	// Nearby bytes can be misread here, but a token loses at most its first two
	// characters.
	for name, in := range map[string]string{
		"wide spaces before any ASCII": le("　　　　設定\r\n" + token),
		"divider before any ASCII":     le("─────────\r\n" + token),
		"short odd-length append":      le(bom+"A=1\r\n") + "B=22\n" + le(token),
		"both byte orders":             le("A=1\r\n") + be(token),
		"inside a binary":              "\x7fELF\x02\x00\x00\x00" + le(token) + "\x00\x00\x01\x00",
	} {
		t.Run(name, func(t *testing.T) { require.Contains(t, DecodeUTF16(in), token[2:]) })
	}
}

func TestUTF16Reader(t *testing.T) {
	const token = "API_KEY=not-a-real-secret-123456"
	le := func(s string) string { return encodeUTF16(s, utf16LE) }
	expands := strings.Repeat("以上の設定 🔑\r\n", 500) // Longer in UTF-8.
	for name, in := range map[string]string{
		"empty":           "",
		"plain":           "key = value\n",
		"Latin-1":         "\xff\xe9 = value\n",
		"binary":          "\x00\x01\x00\x00\xff",
		"mark":            le("\ufeff"),
		"little-endian":   le("\ufeff" + expands + token + "\r\n"),
		"big-endian":      encodeUTF16("\ufeff"+expands+token, utf16BE),
		"repeated marks":  le(strings.Repeat("\ufeff", 100) + token),
		"truncated":       le("\ufeff"+token) + "x",
		"plain append":    le("\ufeffA=1\r\n") + token + "\n",
		"short append":    le("\ufeffA=1\r\n") + "TOKEN_123456\n",
		"UTF-16 append":   strings.Repeat("# é plain\n", 1000) + le("# 設定\r\n"+token),
		"every encoding":  "A=1\n" + le("NAME = 2\r\n"+expands) + token + "\n" + encodeUTF16("NAME = 3\r\n"+expands+token, utf16BE),
		"UTF-16 then NUL": le("\ufeffA=1\r\n"+token) + "\x00\x00\x01\x02",
	} {
		t.Run(name, func(t *testing.T) {
			want := DecodeUTF16(in)
			read := func(r io.Reader) (string, error) {
				got, err := io.ReadAll(bufio.NewReader(r))
				return string(got), err
			}
			for _, source := range []io.Reader{strings.NewReader(in), iotest.DataErrReader(strings.NewReader(in))} {
				got, err := read(newUTF16Reader(source))
				require.NoError(t, err)
				require.Equal(t, want, got)
			}

			// Text read before a failure is not lost.
			failure := errors.New("disconnected")
			got, err := read(newUTF16Reader(io.MultiReader(strings.NewReader(in), iotest.ErrReader(failure))))
			require.ErrorIs(t, err, failure)
			require.Equal(t, want, got)

			// Bytes that the caller read ahead count as the start of the stream.
			ahead := []byte(in[:len(in)/2])
			reader := newUTF16Reader(strings.NewReader(in[len(ahead):]))
			keep, buffered := reader.Decode(ahead, nil)
			got, err = read(reader)
			require.NoError(t, err)
			if !buffered {
				got = string(ahead[:keep]) + got
			}
			require.Equal(t, want, got)
		})
	}

	// UTF-16 without a mark can start at the end of one read.
	for _, order := range []bool{utf16LE, utf16BE} {
		in := "# plain\n" + encodeUTF16(token+"\r\n", order)
		for i := range in {
			got, err := io.ReadAll(newUTF16Reader(io.MultiReader(strings.NewReader(in[:i]), strings.NewReader(in[i:]))))
			require.NoError(t, err)
			require.Contains(t, string(got), token, "split at %d", i)
		}
	}

	// A byte at a time is the hardest way to read a stream.
	for _, order := range []bool{utf16LE, utf16BE} {
		got, err := io.ReadAll(newUTF16Reader(iotest.OneByteReader(strings.NewReader(encodeUTF16("\ufeff"+expands+token, order)))))
		require.NoError(t, err)
		require.Equal(t, expands+token, string(got))
	}

	// Tiny caller buffers (smaller than or equal to maxHoldTail) and (0, nil)
	// source reads must make progress without spinning or losing bytes.
	for _, bufSize := range []int{1, 16, maxHoldTail} {
		in := strings.Repeat("a", 100) + le("# 設定ファイル\n"+token+"\n")
		r := newUTF16Reader(strings.NewReader(in))
		var out strings.Builder
		buf := make([]byte, bufSize)
		for {
			n, err := r.Read(buf)
			out.Write(buf[:n])
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)
		}
		require.Equal(t, DecodeUTF16(in), out.String(), "bufSize=%d", bufSize)
	}
	zeroReads := 0
	rZero := newUTF16Reader(readerFunc(func(p []byte) (int, error) {
		zeroReads++
		if zeroReads == 1 {
			return copy(p, "a"), nil
		}
		if zeroReads == 2 {
			return 0, nil
		}
		return 0, io.EOF
	}))
	nZero, errZero := rZero.Read(make([]byte, 8))
	require.NoError(t, errZero)
	require.Equal(t, 0, nZero)
	restZero, errZero := io.ReadAll(rZero)
	require.NoError(t, errZero)
	require.Equal(t, "a", string(restZero))

	// BOM bytes appearing at a read boundary after offset 0 must not trigger
	// UTF-16 decoding on binary data.
	binBOM := strings.Repeat("a", 4096) + "\xff\xfe\x01\x02\x03\x04"
	gotBin, err := io.ReadAll(newUTF16Reader(io.MultiReader(strings.NewReader(binBOM[:4096]), strings.NewReader(binBOM[4096:]))))
	require.NoError(t, err)
	require.Equal(t, binBOM, string(gotBin))

	// UTF-32LE BOM split across reads stays unchanged.
	utf32BOM := "\xff\xfe\x00\x00k\x00\x00\x00e\x00\x00\x00"
	gotUTF32, err := io.ReadAll(newUTF16Reader(iotest.OneByteReader(strings.NewReader(utf32BOM))))
	require.NoError(t, err)
	require.Equal(t, utf32BOM, string(gotUTF32))

	// Sliding BOM-less UTF-16 across read buffer edges (including 32 KiB
	// io.Copy and 512 B probe boundaries) must match DecodeUTF16 byte for byte.
	for _, bufSize := range []int{512, 32 * 1024} {
		for _, text := range []string{
			"# 設定ファイル\nkey = value\n",
			"鍵は" + token + "です",
			"# 設定ファイル\n鍵は" + token + "です\nデータベース 接続の設定\n",
		} {
			for _, order := range []bool{utf16LE, utf16BE} {
				u16 := encodeUTF16(text, order)
				for delta := -64; delta <= 64; delta++ {
					plainLen := bufSize - 1 + delta
					plain := strings.Repeat("plain line\n", plainLen/11+2)[:plainLen]
					full := plain + u16
					var dst strings.Builder
					_, err := io.CopyBuffer(&dst, newUTF16Reader(strings.NewReader(full)), make([]byte, bufSize))
					require.NoError(t, err)
					require.Equal(t, DecodeUTF16(full), dst.String(), "buf=%d plainLen=%d bigEndian=%v", bufSize, plainLen, order)
				}
			}
		}
	}
}

// A live stream must not wait for more input once a line is complete.
func TestUTF16ReaderDoesNotDelayLines(t *testing.T) {
	lines := []string{"\r\n", "a\n", "ok\r\n", "key=v\n", "以上\n", "設定 一\r\n", "中中中中\n", "🔑\n", "token = not-a-real-secret-123456 上\r\n"}
	for name, encode := range map[string]func(string) string{
		"UTF-8":         func(s string) string { return s },
		"little-endian": func(s string) string { return encodeUTF16(s, utf16LE) },
		"big-endian":    func(s string) string { return encodeUTF16(s, utf16BE) },
	} {
		t.Run(name, func(t *testing.T) {
			sent := encode("\ufeff")
			reader := newUTF16Reader(readerFunc(func(p []byte) (int, error) {
				require.NotEmpty(t, sent, "waited for another line")
				n := copy(p, sent)
				sent = sent[n:]
				return n, nil
			}))
			if name == "UTF-8" {
				sent = ""
			}
			for _, line := range lines {
				sent += encode(line)
				got := ""
				for len(got) < len(line) {
					buf := make([]byte, 64)
					n, err := reader.Read(buf)
					require.NoError(t, err)
					got += string(buf[:n])
				}
				require.Equal(t, line, got)
			}
		})
	}

	readOnce := func(in string) string {
		source := strings.NewReader(in)
		got := make([]byte, 64)
		n, err := newUTF16Reader(readerFunc(func(p []byte) (int, error) {
			require.NotZero(t, source.Len(), "waited for more than %q", in)
			return source.Read(p)
		})).Read(got)
		require.NoError(t, err)
		return string(got[:n])
	}

	// Nor must it wait when the next line has already begun.
	for _, order := range []bool{utf16LE, utf16BE} {
		for _, next := range []string{"b", "以", "key=v"} {
			in := encodeUTF16("\ufeffa 上\n"+next, order)
			for _, end := range []int{len(in), len(in) - 1} {
				require.Contains(t, readOnce(in[:end]), "a 上\n")
			}
		}
	}

	// Other bytes pass through at once too.
	for _, in := range []string{"a\x00b\n", "h\x00i\x00\n\x00", "\x00h\x00i\x00\n", "\xff\n"} {
		require.Equal(t, in, readOnce(in))
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestDecodeUTF16LeavesOtherBytesAlone(t *testing.T) {
	for name, in := range map[string]string{
		"empty":            "",
		"ascii":            "key = value\n",
		"utf-8":            "# clé 日本語 🔑\n",
		"utf-8 mark":       "\xef\xbb\xbfkey = value\n",
		"latin-1":          "cl\xe9 = value\n",
		"lone NUL":         "\x00key = value\n",
		"NUL records":      "A=1\x00TOKEN=abc\x00B=2\x00",
		"short strings":    "a\x00b\x00c\x00\x00",
		"NULs":             strings.Repeat("\x00", 64),
		"png":              "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01\x00\x00\x00\x01\x00\x08\x06\x00\x00\x00",
		"elf":              "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00\x01\x00\x00\x00",
		"utf-32":           "k\x00\x00\x00e\x00\x00\x00y\x00\x00\x00=\x00\x00\x00",
		"utf-32le bom":     "\xff\xfe\x00\x00k\x00\x00\x00e\x00\x00\x00y\x00\x00\x00=\x00\x00\x00",
		"16-bit samples":   "\x10\x80\x00\x81\x20\x7f\x00\x80\x01\x80",
		"seven characters": encodeUTF16("key = 1", utf16LE),
		"16-bit numbers":   "\x0e\x00\x0f\x00\x10\x00\x11\x00\x12\x00\x13\x00api_key=abcdef\x00",
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, in, DecodeUTF16(in)) })
	}
}

// Whatever precedes a token, decoding must not hide it. Resynchronizing can
// cost at most the token's first two characters.
func FuzzDecodeUTF16(f *testing.F) {
	const token = "KEY=not-a-real-secret-123456"
	for _, seed := range []string{
		"", "A=1\n", "\xff\xfe", "\xfe\xff", "\xff\xfe\x00\x00", "x\x00y\x00z\x00", "\x00\xd8",
		encodeUTF16("\ufeffか上　　　　\r\nkey = 1", utf16LE), encodeUTF16("key = 1\r\n", utf16BE) + "x",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, prefix string) {
		if !strings.Contains(prefix, "\x00") && !strings.HasPrefix(prefix, "\xff\xfe") && !strings.HasPrefix(prefix, "\xfe\xff") {
			require.Equal(t, prefix, DecodeUTF16(prefix))
		}
		want := DecodeUTF16(prefix + token)
		require.Contains(t, want, token[2:])
		got, err := io.ReadAll(newUTF16Reader(iotest.HalfReader(strings.NewReader(prefix + token))))
		require.NoError(t, err)
		require.Contains(t, string(got), token[2:])
		require.Contains(t, DecodeUTF16(prefix+encodeUTF16(token, utf16LE)), token[2:])
		require.Contains(t, DecodeUTF16(prefix+encodeUTF16(token, utf16BE)), token[2:])
		require.Contains(t, DecodeUTF16(prefix+encodeUTF16(token+"設定", utf16LE)), token[2:])
		require.Contains(t, DecodeUTF16(prefix+encodeUTF16(token+"設定", utf16BE)), token[2:len(token)-1])
	})
}
