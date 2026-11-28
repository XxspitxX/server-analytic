//go:build linux

package sysinfo

import (
	"os"
	"strconv"
	"strings"

	"server-analytic/internal/detectors"
)

// fillDeleted detecta binarios borrados leyendo /proc/<pid>/exe.
func fillDeleted(p *detectors.Proc) {
	l, err := os.Readlink("/proc/" + strconv.Itoa(int(p.PID)) + "/exe")
	if err != nil {
		return
	}
	if strings.HasSuffix(l, " (deleted)") {
		p.Deleted = true
		p.Exe = strings.TrimSuffix(l, " (deleted)")
	}
}
