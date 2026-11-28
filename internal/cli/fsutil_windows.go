//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

func writableDir(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.IsDir()
}

func freeBytes(dir string) (uint64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return 0, false
	}
	return free, true
}
