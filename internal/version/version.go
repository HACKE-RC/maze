// Package version reports which maze release a binary was built from.
package version

import (
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
)

// Module is the Go module maze is released as.
const Module = "github.com/HACKE-RC/maze"

// Current is the release this binary was built from, such as "0.2.0". go install stamps it
// from the module tag; a build that is not a tagged release reports "dev".
var Current = current()

func current() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		if r, ok := Parse(info.Main.Version); ok {
			return r.String()
		}
	}
	return "dev"
}

// Release is a major.minor.patch version.
type Release [3]uint64

// Parse reads a release such as "v1.2.3" or "1.2.3". Pseudo-versions, pre-releases and
// anything with build metadata are not releases.
func Parse(s string) (Release, bool) {
	var r Release
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) != len(r) {
		return Release{}, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return Release{}, false
		}
		r[i] = n
	}
	return r, true
}

// Newer reports whether r is a later release than other.
func (r Release) Newer(other Release) bool {
	return slices.Compare(r[:], other[:]) > 0
}

func (r Release) String() string {
	return fmt.Sprintf("%d.%d.%d", r[0], r[1], r[2])
}
