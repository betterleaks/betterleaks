package stream

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReaderFragmentsTracksLinesAcrossChunks(t *testing.T) {
	type chunk struct {
		Raw       string
		StartLine int
	}
	var fragments []chunk
	err := Read(
		t.Context(),
		io.MultiReader(strings.NewReader("one"), strings.NewReader("\n\ntwo")),
		func(raw string, line, _ int, err error) error {
			fragment := chunk{Raw: raw, StartLine: line}
			require.NoError(t, err)
			fragments = append(fragments, fragment)
			return nil
		},
	)
	require.NoError(t, err)
	require.Len(t, fragments, 2)
	assert.Equal(t, chunk{Raw: "one\n\n", StartLine: 1}, fragments[0])
	assert.Equal(t, chunk{Raw: "two", StartLine: 3}, fragments[1])
}

func TestReadaheadKeepsChunkBoundaries(t *testing.T) {
	type chunk struct {
		Raw          string
		Line, Column int
	}
	collect := func(content io.Reader) []chunk {
		var chunks []chunk
		require.NoError(t, Read(t.Context(), content, func(raw string, line, column int, err error) error {
			require.NoError(t, err)
			chunks = append(chunks, chunk{raw, line, column})
			return nil
		}))
		return chunks
	}

	// Refills that are not a multiple of 4 KB leave readahead with partial
	// requests to satisfy.
	defer func(size int) {
		readaheadSize = size
		readaheadPool = sync.Pool{New: newReadahead}
	}(readaheadSize)
	readaheadSize = 10_007
	readaheadPool = sync.Pool{New: newReadahead}

	// Blank-line density decides how lookahead ends: the 25 KB budget runs
	// out, or a safe boundary appears early at a varying offset.
	rng := rand.New(rand.NewPCG(1, 2))
	for _, blankLineOdds := range []int{0, 100_000, 5_000, 200} {
		for range 8 {
			data := make([]byte, BufferSize+rng.IntN(4*BufferSize))
			for i := range data {
				data[i] = byte(rng.IntN(256))
				if blankLineOdds > 0 && rng.IntN(blankLineOdds) == 0 && i+1 < len(data) {
					data[i], data[i+1] = '\n', '\n'
				}
			}
			path := filepath.Join(t.TempDir(), "data.bin")
			require.NoError(t, os.WriteFile(path, data, 0o600))
			file, err := os.Open(path)
			require.NoError(t, err)

			// Hide *os.File so the reference takes the direct-read path.
			want := collect(struct{ io.Reader }{bytes.NewReader(data)})
			got := collect(file)
			require.NoError(t, file.Close())
			require.Equal(t, len(want), len(got), "size %d", len(data))
			for i := range want {
				require.Equal(t, want[i], got[i], "size %d chunk %d", len(data), i)
			}
		}
	}
}

func TestPreloadedMatchesDirectReads(t *testing.T) {
	encodings := map[string]func(string) string{
		"UTF-8": func(s string) string { return s },
		"UTF-16": func(s string) string {
			out := []byte("\xff\xfe")
			for _, u := range utf16.Encode([]rune(s)) {
				out = binary.LittleEndian.AppendUint16(out, u)
			}
			return string(out)
		},
		// Half of the text, so that the switch lands on every kind of chunk.
		"UTF-8 then UTF-16": func(s string) string {
			split := strings.LastIndexByte(s[:len(s)/2], '\n') + 1
			out := []byte(s[:split])
			for _, u := range utf16.Encode([]rune(s[split:])) {
				out = binary.LittleEndian.AppendUint16(out, u)
			}
			return string(out)
		},
	}
	for _, size := range []int{0, 100, 512, 8191, 8192, BufferSize - 1, BufferSize, BufferSize + 1, 3*BufferSize + 17} {
		for name, encode := range encodings {
			testPreloaded(t, fmt.Sprintf("%s size=%d", name, size), strings.Repeat("line of text é 設定\n", size/21+1), encode)
		}
	}
}

func testPreloaded(t *testing.T, name, text string, encode func(string) string) {
	t.Helper()
	type chunk struct {
		Raw          string
		Line, Column int
	}
	path := filepath.Join(t.TempDir(), "sample.txt")
	require.NoError(t, os.WriteFile(path, []byte(encode(text)), 0o600))

	var want []chunk
	f, err := os.Open(path)
	require.NoError(t, err)
	require.NoError(t, Read(t.Context(), f, func(raw string, line, col int, err error) error {
		require.NoError(t, err)
		want = append(want, chunk{raw, line, col})
		return nil
	}))
	require.NoError(t, f.Close())

	// Positions refer to the decoded text, wherever the chunks were cut.
	read := ""
	for _, c := range want {
		require.Equal(t, strings.Count(read, "\n")+1, c.Line, name)
		require.Equal(t, len(read)-strings.LastIndexByte(read, '\n')-1, c.Column, name)
		read += c.Raw
	}
	require.True(t, text == read, "%s: text changed", name)

	// Test ReadPreloaded
	f, err = os.Open(path)
	require.NoError(t, err)
	buf := chunkpool.Get()
	n, rerr := io.ReadAtLeast(f, *buf, 512)
	eof := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
	if !eof {
		require.NoError(t, rerr)
	}
	var got []chunk
	require.NoError(t, ReadPreloaded(t.Context(), f, buf, n, eof, func(raw string, line, col int, err error) error {
		require.NoError(t, err)
		got = append(got, chunk{raw, line, col})
		return nil
	}))
	require.NoError(t, f.Close())
	require.Equal(t, want, got, "ReadPreloaded %s", name)

	// Test ReadOwnedPreloaded
	f, err = os.Open(path)
	require.NoError(t, err)
	buf = chunkpool.Get()
	n, rerr = io.ReadAtLeast(f, *buf, 512)
	eof = rerr == io.EOF || rerr == io.ErrUnexpectedEOF
	if !eof {
		require.NoError(t, rerr)
	}
	var gotOwned []chunk
	require.NoError(t, ReadOwnedPreloaded(t.Context(), f, buf, n, eof, func(raw string, owned *[]byte, line, col int, err error) error {
		require.NoError(t, err)
		gotOwned = append(gotOwned, chunk{strings.Clone(raw), line, col})
		chunkpool.Put(owned)
		return nil
	}))
	require.NoError(t, f.Close())
	require.Equal(t, want, gotOwned, "ReadOwnedPreloaded %s", name)
}
