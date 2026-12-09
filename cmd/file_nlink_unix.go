//go:build unix

package cmd

import (
	"os"
	"syscall"
)

func hasSingleHardLink(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
