// Package stream provides buffered text chunks with stable ownership and line numbers.
package stream

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unsafe"

	"github.com/betterleaks/betterleaks/v2/internal/chunkpool"
	"github.com/betterleaks/betterleaks/v2/internal/codec"
)

// BufferSize is the initial number of bytes read for each chunk.
const BufferSize = chunkpool.BufferSize

var newlineBytes = []byte{'\n'}

var (
	readerPool = sync.Pool{
		New: func() any {
			// Match bufio.NewReader's default size to preserve chunk boundaries
			// when readUntilSafeBoundary reads ahead.
			return &textReader{Reader: bufio.NewReader(nil), decoder: codec.UTF16Reader{Source: nil}}
		},
	}
	readaheadPool = sync.Pool{New: newReadahead}
)

// readaheadSize is the read size for files longer than one chunk. Lookahead
// otherwise costs a read syscall for every 4 KB the boundary search consumes.
// Tests change it to misalign buffer refills.
var readaheadSize = 256 << 10

func newReadahead() any {
	return bufio.NewReaderSize(nil, readaheadSize)
}

// fullReader fills each request unless its source ends, as regular file reads
// do. The 4 KB reader above it therefore keeps the same chunk boundaries.
type fullReader struct{ reader *bufio.Reader }

func (r fullReader) Read(p []byte) (int, error) {
	n, err := io.ReadFull(r.reader, p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return n, err
}

// readahead reports whether content is a regular file. Pipes and other
// streams keep returning whatever bytes are available.
func readahead(content io.Reader) (*os.File, bool) {
	file, ok := content.(*os.File)
	if !ok {
		return nil, false
	}
	info, err := file.Stat()
	return file, err == nil && info.Mode().IsRegular() && info.Size() > BufferSize
}

// Read yields owned text chunks, one-based starting lines, and the zero-based
// byte offset of each chunk on its first line. UTF-16 text is decoded first, so
// chunks, lines and offsets all refer to UTF-8. Read failures are
// yielded after any final bytes; a callback error stops reading immediately.
// The caller owns content and must interrupt any blocked Read itself.
func Read(ctx context.Context, content io.Reader, yield func(string, int, int, error) error) error {
	return readOwned(ctx, content, nil, 0, false, copyChunks(yield))
}

// ReadPreloaded is like Read, starting from n bytes already read into buf
// (acquired from chunkpool.Get) before continuing from content when !eof.
// ReadPreloaded takes ownership of buf and returns it to chunkpool.
func ReadPreloaded(ctx context.Context, content io.Reader, buf *[]byte, n int, eof bool, yield func(string, int, int, error) error) error {
	return readOwned(ctx, content, buf, n, eof, copyChunks(yield))
}

func copyChunks(yield func(string, int, int, error) error) func(string, *[]byte, int, int, error) error {
	return func(raw string, owned *[]byte, line, columnOffset int, err error) error {
		if owned != nil {
			raw = strings.Clone(raw)
			chunkpool.Put(owned)
		}
		return yield(raw, line, columnOffset, err)
	}
}

// smallChunkCopyThreshold is the minimum chunk size for zero-copy pooled
// buffer ownership transfer in ReadOwned. Smaller chunks are copied into
// right-sized strings so short files do not pin 125 KB buffers in worker queues.
const smallChunkCopyThreshold = 8192

// ReadOwned yields zero-copy text chunks backed by pooled buffers from
// chunkpool for large chunks, and independent copied strings for small chunks.
// When ownedBuf != nil, ownership transfers to yield, which must call
// chunkpool.Put(ownedBuf) after no string derived from raw can be read.
func ReadOwned(ctx context.Context, content io.Reader, yield func(string, *[]byte, int, int, error) error) error {
	return readOwned(ctx, content, nil, 0, false, yield)
}

// ReadOwnedPreloaded is like ReadOwned, starting from n bytes already read into
// buf (acquired from chunkpool.Get) before continuing from content when !eof.
// ReadOwnedPreloaded takes ownership of buf and either transfers it to yield or
// returns it to chunkpool.
func ReadOwnedPreloaded(ctx context.Context, content io.Reader, buf *[]byte, n int, eof bool, yield func(string, *[]byte, int, int, error) error) error {
	return readOwned(ctx, content, buf, n, eof, yield)
}

func readOwned(ctx context.Context, content io.Reader, preBuf *[]byte, preN int, preEOF bool, yield func(string, *[]byte, int, int, error) error) error {
	buf := preBuf
	defer func() {
		chunkpool.Put(buf)
	}()

	if preBuf != nil && preEOF {
		if err := ctx.Err(); err != nil {
			return err
		}
		if preN == 0 {
			return nil
		}
		chunk := (*buf)[:preN]
		var raw string
		var owned *[]byte
		if len(chunk) >= smallChunkCopyThreshold {
			raw = unsafe.String(unsafe.SliceData(chunk), len(chunk))
			owned = buf
			buf = nil
		} else {
			raw = string(chunk)
		}
		if err := yield(codec.DecodeUTF16(raw), owned, 1, 0, nil); err != nil {
			return err
		}
		return ctx.Err()
	}

	reader := getReader(content)
	defer putReader(reader)

	nextLine := 1
	nextColumnOffset := 0
	firstRead := true
	hasPreload := preBuf != nil && preN > 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		if buf == nil {
			buf = chunkpool.Get()
		}
		buffer := *buf
		var n int
		var readErr error
		fullFirst := false
		if hasPreload {
			hasPreload = false
			fullFirst = preN == len(buffer)
			var buffered bool
			if n, buffered = reader.decoder.Decode(buffer[:preN], nil); buffered || n == 0 {
				n, readErr = reader.Read(buffer)
			}
		} else {
			n, readErr = reader.Read(buffer)
			fullFirst = firstRead && (n >= len(buffer)-codec.MaxHoldTail || (n > len(buffer)/3 && reader.decoder.Decoded()))
		}
		if n == 0 {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return yield("", nil, nextLine, 0, readErr)
			}
			return nil
		}
		// A full first read bypassed the empty 4 KB buffer, so swapping its
		// source here drops nothing. Smaller files skip the Stat syscall and
		// keep direct reads.
		if firstRead && fullFirst && readErr == nil {
			if file, ok := readahead(content); ok {
				ahead := readaheadPool.Get().(*bufio.Reader)
				ahead.Reset(file)
				defer func() {
					ahead.Reset(nil)
					readaheadPool.Put(ahead)
				}()
				reader.decoder.Source = fullReader{ahead}
			}
		}
		firstRead = false

		chunk := buffer[:n]

		var boundaryErr error
		if readErr == nil {
			chunk, boundaryErr = readUntilSafeBoundary(reader.Reader, chunk, n, maxPeekSize)
			if boundaryErr == nil {
				chunk, boundaryErr = finishLine(reader.Reader, chunk)
			}
		}

		chunkLine := nextLine
		chunkColOffset := nextColumnOffset
		isEOF := errors.Is(boundaryErr, io.EOF) || errors.Is(readErr, io.EOF)
		if !isEOF {
			if lines := bytes.Count(chunk, newlineBytes); lines > 0 {
				nextLine += lines
				nextColumnOffset = len(chunk) - bytes.LastIndexByte(chunk, '\n') - 1
			} else {
				nextColumnOffset += len(chunk)
			}
		}

		var raw string
		var owned *[]byte
		if len(chunk) >= smallChunkCopyThreshold && &chunk[0] == &buffer[0] {
			raw = unsafe.String(unsafe.SliceData(chunk), len(chunk))
			owned = buf
			buf = nil
		} else {
			raw = string(chunk)
		}
		if err := yield(raw, owned, chunkLine, chunkColOffset, nil); err != nil {
			return err
		}

		if isEOF {
			return ctx.Err()
		}
		if boundaryErr != nil {
			return yield("", nil, nextLine, 0, fmt.Errorf("could not read until safe boundary: %w", boundaryErr))
		}
		if readErr != nil {
			return yield("", nil, nextLine, 0, readErr)
		}
	}
}

// textReader buffers a stream after decoding any UTF-16 in it.
type textReader struct {
	*bufio.Reader
	decoder codec.UTF16Reader
}

func getReader(content io.Reader) *textReader {
	reader := readerPool.Get().(*textReader)
	reader.decoder = codec.UTF16Reader{Source: content}
	reader.Reset(&reader.decoder)
	return reader
}

func putReader(reader *textReader) {
	reader.decoder = codec.UTF16Reader{Source: nil}
	readerPool.Put(reader)
}
