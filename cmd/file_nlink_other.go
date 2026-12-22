//go:build !unix

package cmd

import "os"

func hasSingleHardLink(os.FileInfo) bool {
	return false
}
