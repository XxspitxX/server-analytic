//go:build !windows

package hardening

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"server-analytic/internal/detectors"
)

func ownerName(env *detectors.Env, st os.FileInfo) string {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	uid := strconv.FormatUint(uint64(s.Uid), 10)
	if b, err := env.FS.ReadFileMax("/etc/passwd", 8<<20); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, ":")
			if len(f) > 2 && f[2] == uid {
				return f[0]
			}
		}
	}
	if !env.FS.IsHost() {
		return "" // en fixtures el uid real no corresponde al passwd del árbol
	}
	return uid
}
