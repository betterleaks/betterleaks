//go:build !unix

package gitfs

import "io"

type PackWindow struct {
	Data []byte
	Off  int64
}

func (*PackWindow) Release() {}

type PackWindows struct{}

func NewPackWindows(io.ReaderAt, int64, int64, int) *PackWindows { return nil }
func (*PackWindows) Acquire(int64) (PackWindow, bool, error) {
	return PackWindow{Data: nil, Off: 0}, false, nil
}
func (*PackWindows) Close() error { return nil }
