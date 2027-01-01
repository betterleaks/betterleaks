// Package chunkpool manages pooled backing buffers for internal source-to-scanner
// ownership transfer. Public Source implementations and custom decorators always
// receive independent copied strings.
package chunkpool

import "sync"

const (
	// BufferSize is the initial number of bytes read for each chunk.
	BufferSize = 100 * 1_000 // 100 KB
	// MaxPeekSize is the spare capacity kept in each pooled buffer for safe
	// boundary lookahead without reallocating: 25 KB to find a blank line, and
	// 2 KiB to finish the last line.
	MaxPeekSize = 25*1_000 + 2*1024
)

var pool = sync.Pool{
	New: func() any {
		buf := make([]byte, BufferSize, BufferSize+MaxPeekSize)
		return &buf
	},
}

// Get returns a pooled chunk buffer of length BufferSize and capacity
// BufferSize+MaxPeekSize.
func Get() *[]byte {
	buf := pool.Get().(*[]byte)
	*buf = (*buf)[:BufferSize]
	return buf
}

// Put returns a chunk buffer acquired from Get to the pool. Passing nil is a
// no-op. Callers must ensure no string derived from buf can be read after Put.
func Put(buf *[]byte) {
	if buf == nil {
		return
	}
	if cap(*buf) != BufferSize+MaxPeekSize {
		return
	}
	*buf = (*buf)[:BufferSize]
	pool.Put(buf)
}
