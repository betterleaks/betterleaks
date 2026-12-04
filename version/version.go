package version

import (
	"runtime/debug"
	"strings"
)

var DefaultMsg = "dev"

// Version can be set at link time with -X.
var Version string

func init() {
	if Version != "" {
		return
	}
	Version = DefaultMsg

	// go install module@version records the downloaded module's checksum.
	// A local checkout can have a tag-derived version but has no module checksum.
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Path == "github.com/betterleaks/betterleaks/v2" && info.Main.Sum != "" {
		Version = strings.TrimPrefix(info.Main.Version, "v")
	}
}
