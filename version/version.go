package version

import (
	"runtime/debug"
	"strings"
)

var DefaultMsg = "dev"

// Version can be set at link time with -X.
var Version string

// An explicit -X Version=dev also takes precedence over the module version.
var linkerStamped = Version != ""

func init() {
	if !linkerStamped {
		Version = DefaultMsg
	}
}

// SetGoInstallVersion resolves an unstamped CLI's version at startup.
func SetGoInstallVersion() {
	if linkerStamped {
		return
	}
	// go install module@version records the downloaded module's checksum.
	// A local checkout can have a tag-derived version but has no module checksum.
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Path == "github.com/betterleaks/betterleaks/v2" && info.Main.Sum != "" {
		Version = strings.TrimPrefix(info.Main.Version, "v")
	}
}
