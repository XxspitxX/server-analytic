package platform

import (
	"fmt"
	"strconv"
	"strings"
)

// BelowMainMinimums indica si el sistema está por debajo de los mínimos del flavor main
// (research R1): kernel Linux < 3.2, Windows build < 14393 (Server 2016/Win10 1607),
// macOS < 13.
func BelowMainMinimums(h Host) (bool, string) {
	switch h.OSFamily {
	case "linux":
		maj, min := versionPair(h.Kernel)
		if maj > 0 && (maj < 3 || (maj == 3 && min < 2)) {
			return true, fmt.Sprintf("kernel %s < 3.2", h.Kernel)
		}
	case "windows":
		if h.WinBuild > 0 && h.WinBuild < 14393 {
			return true, fmt.Sprintf("Windows build %d < 14393 (Server 2016)", h.WinBuild)
		}
	case "darwin":
		if maj, _ := versionPair(h.OSVersion); maj > 0 && maj < 13 {
			return true, fmt.Sprintf("macOS %s < 13", h.OSVersion)
		}
	}
	return false, ""
}

func versionPair(v string) (int, int) {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' })
	if len(parts) == 0 {
		return 0, 0
	}
	a, _ := strconv.Atoi(parts[0])
	b := 0
	if len(parts) > 1 {
		b, _ = strconv.Atoi(parts[1])
	}
	return a, b
}
