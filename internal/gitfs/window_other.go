//go:build !unix

package gitfs

import "os"

type PackWindow struct {
	Data []byte
	Off  int64
}

func (*PackWindow) Release() {}

type PackWindows struct{}

func NewPackWindows(*os.File, int64, int64, int) *PackWindows { return nil }
func (*PackWindows) Acquire(int64) (PackWindow, bool, error)  { return PackWindow{}, false, nil }
func (*PackWindows) Close() error                             { return nil }
