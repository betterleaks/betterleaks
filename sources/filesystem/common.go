package filesystem

import (
	"path/filepath"
	"runtime"

	"github.com/betterleaks/betterleaks/v2/sources"
)

var isWindows = runtime.GOOS == "windows"

// shouldSkipPath checks a path against the skip callback.
// Also handles the Windows forward-slash path normalization workaround.
func shouldSkipPath(skip sources.PrefilterFunc, path string) bool {
	if skip == nil {
		return false
	}
	attrs := map[string]string{sources.AttrPath: path}
	if skip(attrs) {
		return true
	}
	// TODO: Remove this Windows workaround in v9 (gitleaks/gitleaks#1641).
	if isWindows {
		attrs[sources.AttrPath] = filepath.ToSlash(path)
		return skip(attrs)
	}
	return false
}
